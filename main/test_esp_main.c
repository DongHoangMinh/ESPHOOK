#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/ringbuf.h"
#include "driver/uart.h"
#include "esp_system.h"
#include "esp_mac.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "nvs_flash.h"
#include "esp_netif.h"

#include "lwip/sockets.h"

#define WIFI_SSID "M"
#define WIFI_PASS "12345678"

#define TARGET_IP "172.20.10.3"
#define TARGET_PORT 8080

#define MAX_FRAME 2000
#define RINGBUF_SIZE (32 * 1024) /* Ring buffer chứa bản tin DATA */

#define PCAP_UART_NUM UART_NUM_0
#define UART_TX_BUF_SIZE 8192

/*
 * ===================== HAI MỨC ƯU TIÊN =====================
 * Mức 1 (cao nhất): capture() chạy inline trong hook Wi-Fi/LwIP.
 *     - Ghi TRỰC TIẾP frame vào ring buffer (không malloc, không copy trung gian).
 *     - Sau khi đẩy xong vào ring buffer mới chốt thời gian thực thi,
 *       chỉ ghi exec_us vào bảng slot tĩnh (không gọi thêm API nào).
 * Mức 2 (thấp): uart_tx_task lấy bản tin DATA từ ring buffer, gửi qua UART,
 *     rồi đọc slot để dựng và gửi bản tin TIME (raw capture + thời gian giám sát).
 * ============================================================
 *
 * Định dạng bản tin UART (little-endian, packed). Item trong ring buffer
 * CHÍNH LÀ bản tin DATA -> task mức 2 chỉ việc uart_write_bytes().
 *
 *   Header chung (8B): sync=0x5AA5 (u16) | type (u8) | dir (u8) | seq (u32)
 *   DATA  (type=0x01): header | ts_us (i64) | len (u16) | data[len]
 *   TIME  (type=0x02): header | exec_us (u32)
 *
 *   dir: 0 = RX, 1 = TX.  seq dùng để PC ghép DATA <-> TIME và phát hiện drop.
 */
#define FRAME_SYNC 0x5AA5
#define FRAME_TYPE_DATA 0x01
#define FRAME_TYPE_TIME 0x02

#define CAPTURE_TASK_PRIO 3 /* Mức ưu tiên 2: thấp hơn Wi-Fi/LwIP/test task */

typedef struct __attribute__((packed))
{
    uint16_t sync;
    uint8_t type;
    uint8_t dir;
    uint32_t seq;
} frame_hdr_t;

typedef struct __attribute__((packed))
{
    frame_hdr_t h;
    int64_t ts_us; /* esp_timer lúc bắt đầu capture */
    uint16_t len;
    uint8_t data[];
} data_frame_t;

typedef struct __attribute__((packed))
{
    frame_hdr_t h;
    uint32_t exec_us; /* Thời gian thực thi capture() (us) */
} time_frame_t;

/*
 * Bảng slot thời gian: capture() chỉ ghi exec_us vào slot[seq % N] (2 lệnh store),
 * KHÔNG gọi API ring buffer lần 2 -> ảnh hưởng tối thiểu tới hàm __real_*.
 * uart_tx_task (mức 2) tự đọc slot và dựng bản tin TIME gửi lên PC.
 * tag = seq + 1 (0 = slot trống) để consumer biết slot đúng là của seq đang xét.
 * N phải lớn hơn số item tối đa nằm trong ring buffer (~800 với 32 KB).
 */
#define EXEC_SLOTS 1024 /* Lũy thừa của 2 */

typedef struct
{
    uint32_t tag;
    uint32_t exec_us;
} exec_slot_t;

static RingbufHandle_t s_rb;
static uint32_t s_seq;
static exec_slot_t s_exec[EXEC_SLOTS];

// MỨC ƯU TIÊN 1: capture trực tiếp vào ring buffer, đo thời gian sau khi đẩy
static inline void capture(uint8_t dir, const void *buf, size_t len)
{
    int64_t t_start = esp_timer_get_time();

    if (buf == NULL || len < 14 || len > MAX_FRAME || s_rb == NULL)
        return;

    // seq cấp trước khi acquire -> nếu ring đầy thì PC thấy "lỗ" seq = drop
    uint32_t seq = __atomic_fetch_add(&s_seq, 1, __ATOMIC_RELAXED);

    // Xin vùng nhớ ngay trong ring buffer (không chờ, đầy thì drop để không block Wi-Fi/LwIP)
    data_frame_t *f = NULL;
    if (xRingbufferSendAcquire(s_rb, (void **)&f, sizeof(data_frame_t) + len, 0) != pdTRUE)
        return;

    f->h.sync = FRAME_SYNC;
    f->h.type = FRAME_TYPE_DATA;
    f->h.dir = dir;
    f->h.seq = seq;
    f->ts_us = t_start;
    f->len = (uint16_t)len;
    memcpy(f->data, buf, len); // copy duy nhất: frame gốc -> ring buffer

    xRingbufferSendComplete(s_rb, f);

    // Sau khi đã đẩy vào ring buffer mới tính thời gian thực thi capture
    uint32_t exec_us = (uint32_t)(esp_timer_get_time() - t_start);

    // Chỉ lưu vào slot; việc dựng/gửi bản tin TIME do uart_tx_task đảm nhận
    exec_slot_t *s = &s_exec[seq & (EXEC_SLOTS - 1)];
    s->exec_us = exec_us;
    __atomic_store_n(&s->tag, seq + 1, __ATOMIC_RELEASE); // publish sau khi exec_us đã ghi
}

// Đọc exec_us của seq từ bảng slot; false nếu slot chưa ghi hoặc đã bị seq khác đè
static bool exec_slot_read(uint32_t seq, uint32_t *exec_us)
{
    exec_slot_t *s = &s_exec[seq & (EXEC_SLOTS - 1)];
    if (__atomic_load_n(&s->tag, __ATOMIC_ACQUIRE) != seq + 1)
        return false;
    *exec_us = s->exec_us;
    // Kiểm tra lại: nếu producer đè slot trong lúc đọc thì bỏ giá trị
    return __atomic_load_n(&s->tag, __ATOMIC_ACQUIRE) == seq + 1;
}

 extern esp_err_t __real_esp_netif_receive(esp_netif_t *n, void *buffer, size_t len, void *eb);
esp_err_t __wrap_esp_netif_receive(esp_netif_t *n, void *buffer, size_t len, void *eb)
{
    capture(0, buffer, len);
    return __real_esp_netif_receive(n, buffer, len, eb);
}

extern esp_err_t __real_esp_wifi_internal_tx(wifi_interface_t ifx, void *buffer, uint16_t len);
esp_err_t __wrap_esp_wifi_internal_tx(wifi_interface_t ifx, void *buffer, uint16_t len)
{
    capture(1, buffer, len);
    return __real_esp_wifi_internal_tx(ifx, buffer, len);
}

extern esp_err_t __real_esp_wifi_internal_tx_by_ref(wifi_interface_t ifx, void *buffer, size_t len, void *netstack_buf);
esp_err_t __wrap_esp_wifi_internal_tx_by_ref(wifi_interface_t ifx, void *buffer, size_t len, void *netstack_buf)
{
    capture(1, buffer, len);
    return __real_esp_wifi_internal_tx_by_ref(ifx, buffer, len, netstack_buf);
}

// MỨC ƯU TIÊN 2: đẩy raw capture + thời gian giám sát qua UART lên PC
static void uart_tx_task(void *pv)
{
    while (1)
    {
        size_t size = 0;
        void *item = xRingbufferReceive(s_rb, &size, portMAX_DELAY);
        if (item == NULL)
            continue;

        // Item đã đúng định dạng bản tin DATA -> gửi nguyên khối
        const data_frame_t *f = (const data_frame_t *)item;
        uint32_t seq = f->h.seq;
        uint8_t dir = f->h.dir;
        uart_write_bytes(PCAP_UART_NUM, (const char *)item, size);
        vRingbufferReturnItem(s_rb, item);

        // Dựng bản tin TIME từ bảng slot. Producer ghi slot ngay sau SendComplete,
        // nên hầu như luôn có sẵn; nếu chưa (producer bị preempt) thì chờ 1 tick rồi thử lại.
        uint32_t exec_us;
        if (!exec_slot_read(seq, &exec_us))
        {
            vTaskDelay(1);
            if (!exec_slot_read(seq, &exec_us))
                continue; // PC sẽ hiển thị capture_exec_us=N/A
        }

        time_frame_t t = {
            .h = {.sync = FRAME_SYNC, .type = FRAME_TYPE_TIME, .dir = dir, .seq = seq},
            .exec_us = exec_us,
        };
        uart_write_bytes(PCAP_UART_NUM, (const char *)&t, sizeof(t));
    }
}

// --- TASK GỬI CÁC BẢN TIN TEST TX ---
static void test_tx_task(void *pv)
{
    // Chờ 3 giây để PC khởi động xong Wireshark pipe
    vTaskDelay(pdMS_TO_TICKS(3000));

    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
    if (sock < 0)
    {
        vTaskDelete(NULL);
        return;
    }

    struct sockaddr_in dest_addr;
    dest_addr.sin_addr.s_addr = inet_addr(TARGET_IP);
    dest_addr.sin_family = AF_INET;
    dest_addr.sin_port = htons(TARGET_PORT);

    int test_sizes[] = {32, 64, 128, 256, 512, 1024, 1400};
    size_t num_sizes = sizeof(test_sizes) / sizeof(test_sizes[0]);

    uint8_t *tx_buf = malloc(1400);
    if (tx_buf != NULL)
    {
        memset(tx_buf, 0xAA, 1400);
        for (size_t s = 0; s < num_sizes; s++)
        {
            int current_size = test_sizes[s];
            for (int i = 0; i < 50; i++)
            {
                sendto(sock, tx_buf, current_size, 0, (struct sockaddr *)&dest_addr, sizeof(dest_addr));
                vTaskDelay(pdMS_TO_TICKS(15));
            }
            vTaskDelay(pdMS_TO_TICKS(200));
        }
        free(tx_buf);
    }

    close(sock);
    vTaskDelete(NULL);
}

static void event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START)
    {
        esp_wifi_connect();
    }
    else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED)
    {
        esp_wifi_connect();
    }
    else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP)
    {
        esp_wifi_set_ps(WIFI_PS_NONE);
        xTaskCreate(test_tx_task, "test_tx_task", 4096, NULL, 5, NULL);
    }
}

static void wifi_init_sta(void)
{
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    esp_netif_t *netif = esp_netif_create_default_wifi_sta();

    esp_netif_dhcpc_stop(netif);
    esp_netif_ip_info_t ip_info;
    esp_netif_set_ip4_addr(&ip_info.ip, 172, 20, 10, 10);
    esp_netif_set_ip4_addr(&ip_info.gw, 172, 20, 10, 1);
    esp_netif_set_ip4_addr(&ip_info.netmask, 255, 255, 255, 240);
    esp_netif_set_ip_info(netif, &ip_info);

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &event_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &event_handler, NULL, NULL));

    wifi_config_t wc = {
        .sta = {
            .ssid = WIFI_SSID,
            .password = WIFI_PASS,
            .threshold.authmode = WIFI_AUTH_WPA2_PSK,
        },
    };
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
    ESP_ERROR_CHECK(esp_wifi_start());
}

void app_main(void)
{
    esp_log_level_set("*", ESP_LOG_NONE);

    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND)
    {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    uart_config_t uart_config = {
        .baud_rate = 921600,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE};
    uart_param_config(PCAP_UART_NUM, &uart_config);
    uart_driver_install(PCAP_UART_NUM, 4096, UART_TX_BUF_SIZE, 0, NULL, 0);

    s_rb = xRingbufferCreate(RINGBUF_SIZE, RINGBUF_TYPE_NOSPLIT);
    ESP_ERROR_CHECK(s_rb ? ESP_OK : ESP_ERR_NO_MEM);
    xTaskCreate(uart_tx_task, "uart_tx_task", 4096, NULL, CAPTURE_TASK_PRIO, NULL);

    wifi_init_sta();
}