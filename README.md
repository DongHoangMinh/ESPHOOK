# ESP32 Node Monitor

Firmware ESP32 thu các frame mạng đi qua một số điểm trong network stack/Wi-Fi driver. Frame được ghi **thẳng vào FreeRTOS ring buffer**, đo thời gian thực thi hàm capture, rồi gửi qua UART0 theo một giao thức nhị phân đơn giản. Script Python trên máy tính đọc luồng này, ghép mỗi frame với thời gian capture tương ứng, đẩy lên Wireshark dạng **pcapng** (timestamp thực, hướng RX/TX, thời gian capture trong comment), đồng thời xuất thống kê thời gian capture cho các gói UDP thử nghiệm.

> **Giới hạn quan trọng:** Đây không phải Wi-Fi monitor mode và không thu toàn bộ frame 802.11 trong không khí. Firmware chỉ quan sát dữ liệu đi qua các hook được liên kết vào ESP-IDF của chính thiết bị. Nội dung frame thu được phụ thuộc vị trí và định dạng dữ liệu tại các hook này.

## Thành phần

- Firmware ESP-IDF chạy trên ESP32, kết nối Wi-Fi ở chế độ Station với IP tĩnh.
- Các linker wrapper chặn đường nhận/truyền frame và gọi `capture()`.
- Hai mức ưu tiên xử lý:
  - **Mức 1 – `capture()`**: chạy inline trong hook, copy frame trực tiếp vào ring buffer, đo thời gian thực thi và chỉ ghi kết quả vào một bảng slot tĩnh.
  - **Mức 2 – `uart_tx_task`**: task ưu tiên thấp, gửi bản tin DATA từ ring buffer qua UART, rồi đọc bảng slot để dựng và gửi bản tin TIME.
- `esp32_wireshark.py`: đọc UART, ghép DATA ↔ TIME theo `seq`, đẩy pcapng vào Wireshark, phát UDP thử nghiệm từ PC và ghi bốn file CSV.

## Kiến trúc luồng dữ liệu

```text
ESP-IDF / Wi-Fi
  ├─ esp_netif_receive()                  (RX hook, dir=0)
  ├─ esp_wifi_internal_tx()               (TX hook, dir=1)
  └─ esp_wifi_internal_tx_by_ref()        (TX hook, dir=1)
             │
             ▼
  [MỨC 1] capture():
     t_start ─► cấp seq ─► xRingbufferSendAcquire()
             ─► ghi header + memcpy frame thẳng vào ring buffer
             ─► xRingbufferSendComplete()
             ─► exec_us = now - t_start
             ─► s_exec[seq % 1024] = {seq+1, exec_us}   (2 lệnh store)
             │
             ▼
  Ring buffer NOSPLIT 32 KB  (item = bản tin DATA hoàn chỉnh)
             │
             ▼
  [MỨC 2] uart_tx_task (prio 3):
     xRingbufferReceive ─► uart_write_bytes(DATA)
     ─► đọc s_exec[seq] ─► uart_write_bytes(TIME)
             │ UART0, 921600 baud, 8N1
             ▼
  esp32_wireshark.py
     ├─ FrameParser: tách DATA / TIME, tự đồng bộ theo sync 0x5AA5
     ├─ ghép DATA ↔ TIME theo seq
     ├─► Wireshark (stdin, pcapng: timestamp thực + hướng + comment exec_us)
     └─► lọc UDP port 8080 ─► thống kê, 4 file CSV
```

Các wrapper gọi `capture()` rồi chuyển tiếp lời gọi đến hàm thật (`__real_*`), nên chỉ quan sát chứ không thay thế xử lý mạng gốc.

Điểm chính của thiết kế:

- **Không `malloc`, không copy trung gian**: vùng nhớ được xin ngay trong ring buffer (`xRingbufferSendAcquire`), frame gốc chỉ được `memcpy` đúng một lần.
- **Không chặn Wi-Fi/LwIP**: mọi thao tác ring buffer dùng timeout 0; ring buffer đầy thì frame bị bỏ.
- **Thời gian đo sau khi đẩy**: `exec_us` bao gồm kiểm tra, acquire, copy và `SendComplete`. Vì item đã thuộc về consumer sau khi complete, không được ghi thêm vào item đó.
- **`capture()` không tự gửi bản tin TIME**: nó chỉ ghi `exec_us` vào bảng `s_exec[1024]` (slot `seq % 1024`, tag `seq + 1`, store có release). Việc này không gọi API và không lấy lock, nên ảnh hưởng tối thiểu tới hàm `__real_*`. `uart_tx_task` đọc slot sau khi gửi DATA; nếu slot chưa sẵn (producer bị preempt) thì chờ 1 tick rồi thử lại, vẫn không có thì bỏ TIME.
- **Item trong ring buffer chính là bản tin DATA**: task mức 2 không cần đóng gói lại.

## Giao thức UART

UART0 là kênh nhị phân thuần. Mọi trường đều little-endian, packed.

| Bản tin | Bố cục | Kích thước |
|---|---|---|
| Header chung | `sync` u16 = `0x5AA5` (byte `A5 5A`) · `type` u8 · `dir` u8 · `seq` u32 | 8 B |
| DATA (`type=0x01`) | header · `ts_us` i64 · `len` u16 · `data[len]` | 18 B + `len` |
| TIME (`type=0x02`) | header · `exec_us` u32 | 12 B |

- `dir`: `0` = RX, `1` = TX.
- `seq`: tăng nguyên tử cho mỗi lần gọi `capture()` hợp lệ, cấp **trước** khi acquire. Nếu ring buffer đầy, seq đó bị bỏ, nên PC thấy "lỗ" seq và đếm được số frame bị drop.
- `ts_us`: giá trị `esp_timer_get_time()` lúc bắt đầu capture (thời gian từ lúc boot).
- `exec_us`: thời gian thực thi `capture()` tính đến sau khi frame đã nằm trong ring buffer.

Bản TIME do `uart_tx_task` gửi ngay sau bản DATA cùng `seq`. Do RX và TX có thể được capture từ các task khác nhau, thứ tự giữa các seq trên UART có thể hơi xáo trộn; script ghép theo `seq` nên không bị ảnh hưởng.

Log ASCII của bootloader có thể xuất hiện trên UART0 khi khởi động; parser tự bỏ qua nhờ tìm `sync` và kiểm tra tính hợp lệ (`type`, `dir`, `len` trong 14…2000, `exec_us` ≤ 1 s).

## Hiển thị trong Wireshark

Script phát định dạng **pcapng** vào `Wireshark -k -i -`:

- **Time**: thời gian thực, tính bằng giờ PC lúc nhận frame DATA đầu tiên cộng với độ lệch `ts_us` của ESP32.
- **Hướng gói**: lưu trong `epb_flags` (inbound = RX, outbound = TX).
- **Comment** mỗi gói: `seq=<n> dir=<RX|TX> capture_exec_us=<us>`.

Để thêm cột thời gian capture: chọn một gói → mở mục **Packet comments** trong cây chi tiết → chuột phải lên comment → **Apply as Column**. Trường lọc tương ứng là `frame.comment`, ví dụ: `frame.comment contains "dir=TX"`.

Nếu sau 0,5 s một frame DATA vẫn không có TIME đi kèm (TIME bị drop), script vẫn đẩy frame lên Wireshark với `capture_exec_us=N/A`; frame này không được tính vào thống kê.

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
- Wireshark (bản có hỗ trợ pcapng qua pipe; mọi bản hiện hành đều hỗ trợ).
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
| `MAX_FRAME` | 2000 byte | Frame lớn hơn bị bỏ qua |
| `RINGBUF_SIZE` | 32 KB | Dung lượng ring buffer chứa bản tin DATA |
| `EXEC_SLOTS` | 1024 | Số slot của bảng thời gian, phải lớn hơn số item tối đa trong ring buffer |
| `CAPTURE_TASK_PRIO` | 3 | Độ ưu tiên của `uart_tx_task` (mức 2) |
| `UART_TX_BUF_SIZE` | 8192 byte | Bộ đệm TX của driver UART |
| `PCAP_UART_NUM` | UART0 | Kênh phát dữ liệu nhị phân |
| UART | 921600, 8N1 | Tốc độ và định dạng serial |

Ring buffer kiểu `RINGBUF_TYPE_NOSPLIT` dùng thêm khoảng 8 byte header nội bộ cho mỗi item. Một frame 1400 byte chiếm khoảng 1426 byte. Với 32 KB, ring buffer chứa tối đa khoảng 800 frame nhỏ nhất, nên `EXEC_SLOTS = 1024` đủ để slot không bị đè trước khi được đọc.

### Script Python (`esp32_wireshark.py`)

```python
COM_PORT = "COM10"
BAUD_RATE = 921600
ESP32_IP = "172.20.10.10"
UDP_PORT = 8080
WIRESHARK_PATH = r"C:\Program Files\Wireshark\Wireshark.exe"

PENDING_MAX = 256           # số frame DATA tối đa chờ TIME
PENDING_TIMEOUT_S = 0.5     # quá hạn thì đẩy Wireshark không kèm thời gian
```

`ESP32_IP` phải khớp IP tĩnh trong firmware; `MAX_FRAME` trong script phải khớp firmware.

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

Khi dừng, script in dòng tổng kết:

```text
[i] DATA nhận: N | ghép TIME: N | thiếu TIME: N | TIME mồ côi: N | drop trên ESP32 (lỗ seq): N
```

- **thiếu TIME**: DATA tới nhưng `uart_tx_task` không đọc được slot thời gian (hiếm; xảy ra khi producer bị preempt quá 1 tick hoặc slot bị đè).
- **TIME mồ côi**: TIME tới nhưng DATA cùng seq không có; với firmware hiện tại giá trị này bằng 0 trừ khi dữ liệu UART bị lỗi.
- **lỗ seq**: số seq không có DATA, tức là số frame bị mất trên ESP32.

## Phân loại và thống kê gói UDP

Chỉ các frame đã ghép được `exec_us` mới đưa vào thống kê. Script kiểm tra IPv4/UDP với source hoặc destination port 8080:

- `TEST_TX`: `dir = TX` và source IP là IP ESP32.
- `TEST_RX`: `dir = RX` và destination IP là IP ESP32.

Bộ lọc giả định Ethernet header 14 byte và IPv4 header không có option; VLAN, IPv6 hay IPv4 options không được nhận diện. Wireshark vẫn nhận mọi frame, độc lập với bộ lọc CSV.

## File kết quả

| File | Nội dung |
|---|---|
| `hook_latency_test_tx_raw.csv` | Từng gói TEST_TX |
| `hook_latency_test_tx_summary.csv` | Thống kê TEST_TX theo kích thước frame |
| `hook_latency_test_rx_raw.csv` | Từng gói TEST_RX |
| `hook_latency_test_rx_summary.csv` | Thống kê TEST_RX theo kích thước frame |

Cột của file raw:

- `STT`: số thứ tự.
- `Kich_Thuoc_Bytes`: độ dài frame tại hook.
- `Thoi_Gian_Sec`: `ts_us` của ESP32 tính bằng giây từ lúc boot.
- `Do_Tre_us`: `exec_us`, thời gian thực thi `capture()`.

File summary có số lần thu, min/max, trung bình và độ lệch chuẩn. CSV mã hóa UTF-8 có BOM để mở bằng Excel.

Các CSV đang có sẵn trong repository là kết quả của phiên bản cũ (malloc + queue) và sẽ bị ghi đè khi chạy lại. Ở phiên bản mới, `exec_us` còn bao gồm `xRingbufferSendComplete`, nên hai bộ số không so sánh trực tiếp được.

## Cấu trúc repository

```text
.
├── CMakeLists.txt              # Khai báo project ESP-IDF
├── README.md
├── esp32_wireshark.py          # Đọc UART, ghép DATA/TIME, pcapng -> Wireshark, thống kê
├── main/
│   ├── CMakeLists.txt          # Component, esp_ringbuf, linker wrappers
│   └── test_esp_main.c         # Firmware ESP32
├── sdkconfig                   # Cấu hình ESP-IDF
└── hook_latency_test_*.csv     # Kết quả đã xuất
```

## Giới hạn và lưu ý

- Frame bị bỏ nếu buffer không hợp lệ, dài dưới 14 hoặc trên 2000 byte, hoặc ring buffer không còn chỗ. Số frame bị bỏ được suy ra từ lỗ `seq`.
- UART 921600 baud chỉ đạt khoảng 90 KB/s. Khi tải lớn hơn, ring buffer đầy dần và frame bị drop.
- `exec_us` chỉ là thời gian xử lý trong `capture()`, không phải độ trễ Wi-Fi, IP stack, UART hay độ trễ đầu-cuối.
- Thời gian trên Wireshark được suy từ đồng hồ PC tại frame đầu tiên cộng `ts_us`, nên có thể lệch tuyệt đối vài ms; khoảng cách giữa các gói là chính xác theo `esp_timer`.
- Dữ liệu frame được gửi nguyên dạng qua UART và có thể chứa thông tin nhạy cảm. Chỉ capture trên thiết bị và mạng bạn được phép kiểm tra.
- Các hook dựa trên symbol nội bộ ESP-IDF, không phải API ổn định.

## Xử lý sự cố

| Hiện tượng | Kiểm tra |
|---|---|
| Script không mở được COM | Đóng serial monitor/terminal khác, xác nhận đúng cổng |
| Wireshark mở nhưng không có gói | Board đã chạy firmware mới chưa, baud 921600, UART0 không bị chương trình khác chiếm |
| Wireshark không mở | Kiểm tra `WIRESHARK_PATH` |
| Nhiều `capture_exec_us=N/A` / lỗ seq lớn | Tải vượt băng thông UART; giảm tải, tăng `RINGBUF_SIZE` |
| Không có TEST_TX | `TARGET_IP` phải là IP máy tính; port 8080 không bị firewall chặn |
| Không có TEST_RX | ESP32 đã có IP 172.20.10.10; PC gửi được tới ESP32 |
| Có gói trên Wireshark nhưng CSV trống | Gói không phải IPv4/UDP port 8080, hoặc không ghép được TIME |
| Build lỗi `freertos/ringbuf.h` | Kiểm tra `esp_ringbuf` trong `REQUIRES` của `main/CMakeLists.txt` |
| CSV không ghi được | Đóng file trong Excel rồi chạy lại |

## Giấy phép

Chưa có tệp giấy phép trong repository. Hãy thêm giấy phép phù hợp nếu dự án được phân phối công khai.
