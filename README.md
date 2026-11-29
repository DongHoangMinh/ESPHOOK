# ESP32 Node Monitor

Firmware ESP32 thu các frame mạng đi qua một số điểm trong network stack/Wi-Fi driver. Hàm `capture()` được giữ **tối giản**: chỉ chép raw frame vào FreeRTOS ring buffer và đo thời gian thực thi của chính nó (`exec_us`), không timestamp, không số thứ tự. Task ưu tiên thấp gửi frame qua UART0; script Python trên máy tính đọc luồng này, đẩy lên Wireshark dạng **pcapng** (`exec_us` trong comment) và thống kê thời gian capture của các gói UDP thử nghiệm.

> **Giới hạn quan trọng:** Đây không phải Wi-Fi monitor mode và không thu toàn bộ frame 802.11 trong không khí. Firmware chỉ quan sát dữ liệu đi qua các hook được liên kết vào ESP-IDF của chính thiết bị. Nội dung frame thu được phụ thuộc vị trí và định dạng dữ liệu tại các hook này.

## Thành phần

- Firmware ESP-IDF chạy trên ESP32, kết nối Wi-Fi ở chế độ Station với IP tĩnh.
- Các linker wrapper chặn đường nhận/truyền frame và gọi `capture()`.
- Hai mức ưu tiên xử lý:
  - **Mức 1 – `capture()`**: chạy inline trong hook: xin chỗ trong ring buffer, `memcpy` frame, ghi `exec_us` vào 4 byte đầu item rồi complete.
  - **Mức 2 – `uart_tx_task`**: task ưu tiên thấp, lấy frame từ ring buffer, thêm khung `sync + len` rồi gửi `exec_us + frame` qua UART.
- `esp32_wireshark.py`: đọc UART, tách `exec_us` và frame, gắn thời gian lúc PC nhận, đẩy pcapng vào Wireshark, phát UDP thử nghiệm từ PC và ghi bốn file CSV.

## Kiến trúc luồng dữ liệu

```text
ESP-IDF / Wi-Fi
  ├─ esp_netif_receive()                  (RX hook)
  ├─ esp_wifi_internal_tx()               (TX hook)
  └─ esp_wifi_internal_tx_by_ref()        (TX hook)
             │
             ▼
  [MỨC 1] capture():
     t0 ─► xRingbufferSendAcquire(4 + len)
        ─► memcpy frame vào item
        ─► item[0] = exec_us = now - t0
        ─► xRingbufferSendComplete()
             │
             ▼
  Ring buffer NOSPLIT 32 KB  (item = exec_us | raw frame)
             │
             ▼
  [MỨC 2] uart_tx_task (prio 3):
     xRingbufferReceive ─► uart_write_bytes(A5 5A | len | exec_us | data)
             │ UART0, 921600 baud, 8N1
             ▼
  esp32_wireshark.py
     ├─ FrameParser: tách frame, tự đồng bộ theo sync A5 5A
     ├─► Wireshark (stdin, pcapng, timestamp = giờ PC lúc nhận, comment exec_us)
     └─► lọc UDP port 8080 ─► thống kê, 4 file CSV
```

Các wrapper gọi `capture()` rồi chuyển tiếp lời gọi đến hàm thật (`__real_*`), nên chỉ quan sát chứ không thay thế xử lý mạng gốc.

Điểm chính của thiết kế:

- **Một lần copy, không buffer tạm**: vùng nhớ được xin ngay trong ring buffer (`xRingbufferSendAcquire`), frame gốc chỉ được `memcpy` một lần. Không `malloc`.
- **`exec_us` nằm ngay trong item**: ghi vào 4 byte đầu item trước `xRingbufferSendComplete` (sau complete item đã thuộc về consumer, không được ghi nữa). Vì vậy không cần số thứ tự, bảng phụ hay bản tin thời gian riêng.
- **`exec_us` đo những gì**: từ đầu `capture()` qua `SendAcquire` và `memcpy`, tới ngay trước `SendComplete`. Không tính phần `SendComplete`.
- **Không chặn Wi-Fi/LwIP**: timeout 0; ring buffer đầy (hoặc frame quá lớn) thì frame bị bỏ.
- **Mọi việc khác dời khỏi hook**: đóng khung UART do `uart_tx_task` làm; timestamp và chiều RX/TX do PC suy ra.

## Giao thức UART

UART0 là kênh nhị phân thuần:

| Trường | Kích thước | Ghi chú |
|---|---|---|
| `sync` | 2 B | Byte `A5 5A` |
| `len` | 2 B | u16 little-endian, độ dài frame |
| `exec_us` | 4 B | u32 little-endian, thời gian thực thi `capture()` (µs) |
| `data` | `len` B | Raw frame tại hook (Ethernet) |

Log ASCII của bootloader có thể xuất hiện trên UART0 khi khởi động; parser tự bỏ qua nhờ tìm `sync` và kiểm tra `len` trong khoảng 14…2000 và `exec_us` ≤ 1 s.

## Hiển thị trong Wireshark

Script phát định dạng **pcapng** (LINKTYPE_ETHERNET) vào `Wireshark -k -i -`:

- **Time**: giờ PC lúc nhận frame qua UART.
- **Comment** mỗi gói: `capture_exec_us=<us>`.
- Chiều RX/TX xem qua cột Source/Destination.

Để thêm cột thời gian capture: chọn một gói → mở mục **Packet comments** trong cây chi tiết → chuột phải lên comment → **Apply as Column**. Trường lọc tương ứng là `frame.comment`.

## Yêu cầu

### Phần cứng và mạng

- Board ESP32 (target `esp32`) và cáp USB/UART.
- Máy tính mở được cổng COM của ESP32 và chạy Wireshark.
- ESP32 và máy tính cùng mạng, liên lạc UDP hai chiều được.
- Cấu hình mạng đặt cứng trong mã nguồn:
  - ESP32: `172.20.10.10`
  - Gateway: `172.20.10.1`
  - Netmask: `255.255.255.240` (`/28`)
  - Đích gói test TX từ ESP32: `172.20.10.3:8080`

Đảm bảo các địa chỉ trên phù hợp mạng thử nghiệm và không trùng thiết bị khác. Firewall trên PC có thể cần cho phép UDP port 8080.

### Phần mềm

- ESP-IDF (dự án đang dùng 5.3.x) đã cài và khởi tạo môi trường.
- Python 3.
- Wireshark (đọc pcapng qua pipe stdin).
- Thư viện Python:

```powershell
py -m pip install pyserial pandas tabulate
```

## Cấu hình

### Firmware (`main/test_esp_main.c`)

```c
#define WIFI_SSID "your-ssid"
#define WIFI_PASS "your-password"
#define TARGET_IP "172.20.10.3"
#define TARGET_PORT 8080
```

IP tĩnh được đặt trong `wifi_init_sta()`. Không commit mật khẩu Wi-Fi thật vào repository dùng chung.

| Thông số | Giá trị | Ý nghĩa |
|---|---:|---|
| `RINGBUF_SIZE` | 32 KB | Dung lượng ring buffer chứa raw frame |
| `UART_TASK_PRIO` | 3 | Độ ưu tiên của `uart_tx_task` (mức 2) |
| `UART_TX_BUF_SIZE` | 8192 byte | Bộ đệm TX của driver UART |
| `PCAP_UART_NUM` | UART0 | Kênh phát dữ liệu nhị phân |
| UART | 921600, 8N1 | Tốc độ và định dạng serial |

Ring buffer kiểu `RINGBUF_TYPE_NOSPLIT` dùng thêm khoảng 8 byte header nội bộ cho mỗi item. Item lớn hơn khoảng một nửa dung lượng ring buffer sẽ không gửi được.

### Script Python (`esp32_wireshark.py`)

```python
COM_PORT = "COM10"
BAUD_RATE = 921600
ESP32_IP = "172.20.10.10"
UDP_PORT = 8080
WIRESHARK_PATH = r"C:\Program Files\Wireshark\Wireshark.exe"
```

`ESP32_IP` phải khớp IP tĩnh trong firmware.

## Build và flash firmware

Trong terminal đã cấu hình ESP-IDF, tại thư mục dự án:

```powershell
idf.py set-target esp32
idf.py build
idf.py -p COM10 flash
```

Component `main` cần `esp_ringbuf` trong `REQUIRES` (đã khai báo trong `main/CMakeLists.txt`). Firmware dùng linker wrapping:

```cmake
-Wl,--wrap=esp_netif_receive
-Wl,--wrap=esp_wifi_internal_tx
-Wl,--wrap=esp_wifi_internal_tx_by_ref
```

Đây là các symbol nội bộ, phụ thuộc phiên bản ESP-IDF. Khi đổi phiên bản IDF hoặc target, chữ ký hàm có thể thay đổi.

## Chạy

1. Flash firmware và khởi động ESP32.
2. Đóng mọi chương trình đang giữ cổng COM (không mở serial monitor trên UART0 trong lúc thu).
3. Chạy:

```powershell
py esp32_wireshark.py
```

4. Script mở serial, khởi chạy Wireshark với pcapng header, rồi đọc liên tục.
5. Sau 3 giây, script bắn UDP từ PC sang `ESP32_IP:8080` để tạo tải chiều RX.
6. Nhấn `Ctrl+C` để dừng; script in thống kê truyền nhận và xuất bốn bảng.

Firmware chạy `test_tx_task()` sau khi có IP: đợi 3 giây rồi gửi UDP tới `TARGET_IP:8080`. Máy tính phải là host `TARGET_IP` thì mới nhận được các gói test TX.

Mỗi chiều dùng payload `32, 64, 128, 256, 512, 1024, 1400` byte, 50 gói mỗi kích thước. Firmware gửi cách 15 ms, nghỉ 200 ms giữa các kích thước; PC gửi cách 20 ms, nghỉ 500 ms.

Khi dừng, script in tổng số frame nhận được rồi xuất bốn bảng.

## Phân loại và thống kê gói UDP

Script kiểm tra IPv4/UDP với source hoặc destination port 8080:

- `TEST_TX`: source IP là IP ESP32.
- `TEST_RX`: destination IP là IP ESP32.

Bộ lọc giả định Ethernet header 14 byte và IPv4 header không có option; VLAN, IPv6 hay IPv4 options không được nhận diện. Wireshark vẫn nhận mọi frame, độc lập với bộ lọc CSV.

## File kết quả

| File | Nội dung |
|---|---|
| `capture_test_tx_raw.csv` | Từng gói TEST_TX |
| `capture_test_tx_summary.csv` | Thống kê TEST_TX theo kích thước frame |
| `capture_test_rx_raw.csv` | Từng gói TEST_RX |
| `capture_test_rx_summary.csv` | Thống kê TEST_RX theo kích thước frame |

Cột của file raw:

- `STT`: số thứ tự.
- `Kich_Thuoc_Bytes`: độ dài frame tại hook (payload + 42 byte Ethernet/IPv4/UDP).
- `Thoi_Gian_Sec`: thời điểm PC nhận frame, tính từ lúc script khởi động.
- `Do_Tre_us`: `exec_us`, thời gian thực thi `capture()`.

File summary theo từng kích thước có số gói bắt được, min/max, trung bình, độ lệch chuẩn của `exec_us` và tỷ lệ bắt được (so với 50 gói đã gửi). CSV mã hóa UTF-8 có BOM để mở bằng Excel.

Các file `hook_latency_test_*.csv` đang có trong repository là kết quả của phiên bản cũ (malloc + queue, rồi seq + bảng slot); cách đo khác nên không so sánh trực tiếp được.

## Cấu trúc repository

```text
.
├── CMakeLists.txt              # Khai báo project ESP-IDF
├── README.md
├── esp32_wireshark.py          # Đọc UART, tách frame + exec_us, pcapng -> Wireshark, thống kê
├── main/
│   ├── CMakeLists.txt          # Component, esp_ringbuf, linker wrappers
│   └── test_esp_main.c         # Firmware ESP32
├── sdkconfig                   # Cấu hình ESP-IDF
├── capture_test_*.csv          # Kết quả xuất (phiên bản hiện tại)
└── hook_latency_test_*.csv     # Kết quả của phiên bản cũ
```

## Giới hạn và lưu ý

- Frame bị bỏ nếu ring buffer không còn chỗ. Firmware không đếm số frame bị bỏ; tỷ lệ bắt được của gói test trong file summary cho biết mức mất mát.
- UART 921600 baud chỉ đạt khoảng 90 KB/s. Khi tải lớn hơn, ring buffer đầy dần và frame bị drop.
- `exec_us` chỉ là thời gian xử lý trong `capture()`, không phải độ trễ Wi-Fi, IP stack, UART hay độ trễ đầu-cuối. Độ phân giải 1 µs (`esp_timer`); nếu task bị preempt giữa chừng thì giá trị sẽ lớn bất thường.
- Thời gian trên Wireshark là lúc PC nhận frame, trễ hơn lúc frame đi qua hook (do hàng đợi ring buffer và UART) cỡ vài ms; khi tải cao, nhiều frame có thể mang cùng thời điểm.
- Dữ liệu frame được gửi nguyên dạng qua UART và có thể chứa thông tin nhạy cảm. Chỉ capture trên thiết bị và mạng bạn được phép kiểm tra.
- Các hook dựa trên symbol nội bộ ESP-IDF, không phải API ổn định.

## Xử lý sự cố

| Hiện tượng | Kiểm tra |
|---|---|
| Script không mở được COM | Đóng serial monitor/terminal khác, xác nhận đúng cổng |
| Wireshark mở nhưng không có gói | Board đã chạy firmware mới chưa, baud 921600, UART0 không bị chương trình khác chiếm |
| Wireshark không mở | Kiểm tra `WIRESHARK_PATH` |
| Tỷ lệ bắt được thấp | Tải vượt băng thông UART; giảm tải, tăng `RINGBUF_SIZE` |
| Không có TEST_TX, Wireshark chỉ thấy ARP "Who has `TARGET_IP`" | `TARGET_IP` phải là IP thật của máy tính trên cùng mạng (xem `ipconfig`) |
| Không có TEST_RX | ESP32 đã có IP 172.20.10.10; PC gửi được tới ESP32 |
| Có gói trên Wireshark nhưng CSV trống | Gói không phải IPv4/UDP port 8080 |
| Build lỗi `freertos/ringbuf.h` | Kiểm tra `esp_ringbuf` trong `REQUIRES` của `main/CMakeLists.txt` |
| CSV không ghi được | Đóng file trong Excel rồi chạy lại |

## Giấy phép

Chưa có tệp giấy phép trong repository. Hãy thêm giấy phép phù hợp nếu dự án được phân phối công khai.
