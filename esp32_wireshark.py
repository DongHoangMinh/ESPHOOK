import socket
import struct
import subprocess
import threading
import time
import pandas as pd
import serial
from tabulate import tabulate

# ================= CẤU HÌNH HỆ THỐNG =================
COM_PORT = "COM10"               # Cổng Serial của ESP32
BAUD_RATE = 921600
ESP32_IP = "172.20.10.10"        # IP tĩnh của ESP32
UDP_PORT = 8080                  # Cổng thử nghiệm
WIRESHARK_PATH = r"C:\Program Files\Wireshark\Wireshark.exe"

ESP32_IP_BYTES = socket.inet_aton(ESP32_IP)
# =====================================================

# ---------- Giao thức UART từ ESP32 (khớp với test_esp_main.c) ----------
#   sync = A5 5A (2B) | len (u16 LE) | exec_us (u32 LE) | data[len]
SYNC = b"\xa5\x5a"
HDR_SIZE = 8
MAX_EXEC_US = 1_000_000          # exec_us lớn hơn coi như rác (dùng khi đồng bộ lại)
MIN_FRAME = 14                   # Ethernet header
MAX_FRAME = 2000                 # Chỉ để kiểm tra hợp lệ khi đồng bộ lại
TEST_SIZES = [32, 64, 128, 256, 512, 1024, 1400]
PACKETS_PER_SIZE = 50
UDP_FRAME_OVERHEAD = 14 + 20 + 8  # Ethernet + IPv4 + UDP


# ---------- Ghi PCAPNG (để gắn exec_us vào comment từng gói) ----------
def _pad4(b):
    return b + b"\x00" * (-len(b) % 4)


def _block(block_type, body):
    total = 12 + len(body)
    return struct.pack("<II", block_type, total) + body + struct.pack("<I", total)


def pcapng_header():
    shb = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = _block(0x00000001, struct.pack("<HHI", 1, 0, 65535))  # LINKTYPE_ETHERNET
    return shb + idb


def pcapng_packet(ts, data, comment):
    """Enhanced Packet Block: timestamp (us) + opt_comment."""
    ts_us = int(ts * 1e6)
    c = comment.encode()
    opts = struct.pack("<HH", 1, len(c)) + _pad4(c) + struct.pack("<HH", 0, 0)
    body = struct.pack("<IIIII", 0, ts_us >> 32, ts_us & 0xFFFFFFFF,
                       len(data), len(data)) + _pad4(data) + opts
    return _block(0x00000006, body)


class FrameParser:
    """Tách frame từ luồng byte Serial, tự đồng bộ lại theo SYNC."""

    def __init__(self):
        self.buf = bytearray()

    def feed(self, chunk):
        self.buf.extend(chunk)
        out = []
        buf = self.buf
        while True:
            i = buf.find(SYNC)
            if i < 0:
                del buf[:-1]  # giữ lại 1 byte phòng SYNC bị cắt đôi
                break
            if i:
                del buf[:i]
            if len(buf) < HDR_SIZE:
                break
            length, exec_us = struct.unpack_from("<HI", buf, 2)
            if length < MIN_FRAME or length > MAX_FRAME or exec_us > MAX_EXEC_US:
                del buf[:1]
                continue
            end = HDR_SIZE + length
            if len(buf) < end:
                break
            out.append((exec_us, bytes(buf[HDR_SIZE:end])))
            del buf[:end]
        return out


def udp_sender_thread():
    """Luồng phụ: Tự động phát dữ liệu UDP từ PC sang ESP32 (Tạo tải Test RX)"""
    time.sleep(3)
    print("\n[>>>] BẮT ĐẦU PHÁT LUỒNG UDP SANG ESP32 (TẠO TẢI TEST RX)...")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    for size in TEST_SIZES:
        payload = b"A" * size
        print(f"      -> Bắn {PACKETS_PER_SIZE} gói kích thước {size} bytes...")
        for _ in range(PACKETS_PER_SIZE):
            sock.sendto(payload, (ESP32_IP, UDP_PORT))
            time.sleep(0.02)
        time.sleep(0.5)

    sock.close()
    print("[✓] Đã hoàn thành kịch bản phát UDP từ PC.\n")


def classify_test_packet(frame):
    """Trả về TEST_TX / TEST_RX nếu là bản tin UDP port test, ngược lại None.
    Hướng suy ra từ IP: nguồn là ESP32 -> TX, đích là ESP32 -> RX."""
    if len(frame) < 42 or frame[12:14] != b"\x08\x00" or frame[23] != 17:
        return None
    src_port, dst_port = struct.unpack(">HH", frame[34:38])
    if UDP_PORT not in (src_port, dst_port):
        return None
    if frame[26:30] == ESP32_IP_BYTES:
        return "TEST_TX"
    if frame[30:34] == ESP32_IP_BYTES:
        return "TEST_RX"
    return None


def process_stream_data(df):
    """Tạo bảng chi tiết và bảng tổng hợp cho một chiều (TX hoặc RX)"""
    if df is None or df.empty:
        return None, None

    # 1. Bảng chi tiết từng gói tin
    raw_df = df.copy().reset_index(drop=True)
    raw_df.insert(0, "STT", raw_df.index + 1)
    raw_df.columns = ["STT", "Kich_Thuoc_Bytes", "Thoi_Gian_Sec", "Do_Tre_us"]

    # 2. Thống kê theo kích thước frame: thời gian capture + số gói bắt được
    summary_df = (
        raw_df.groupby("Kich_Thuoc_Bytes")["Do_Tre_us"]
        .agg(
            So_Goi_Bat_Duoc="count",
            Min_us="min",
            Max_us="max",
            Trung_Binh_us="mean",
            Do_Lech_Chuan_us="std",
        )
        .reset_index()
    )
    summary_df["Trung_Binh_us"] = summary_df["Trung_Binh_us"].round(2)
    summary_df["Do_Lech_Chuan_us"] = summary_df["Do_Lech_Chuan_us"].round(2)
    summary_df["Ty_Le_Bat_%"] = (summary_df["So_Goi_Bat_Duoc"] / PACKETS_PER_SIZE * 100).round(1)

    return raw_df, summary_df


def export_four_tables(df_tx, df_rx):
    """Kết xuất 4 bảng dữ liệu ra Console và lưu 4 file CSV"""
    try:
        print("\n" + "=" * 85)
        print("           BÁO CÁO THỐNG KÊ CHI TIẾT VÀ TỔNG HỢP 4 BẢNG (TEST TX / RX)")
        print("=" * 85)

        for name, df, raw_no, sum_no, label in (
            ("tx", df_tx, 1, 3, "CHIỀU PHÁT (TEST_TX)"),
            ("rx", df_rx, 2, 4, "CHIỀU NHẬN (TEST_RX)"),
        ):
            raw, summ = process_stream_data(df)
            if raw is None:
                print(f"\n[-] Không có dữ liệu {label}.")
                continue

            raw_file = f"capture_test_{name}_raw.csv"
            sum_file = f"capture_test_{name}_summary.csv"
            raw.to_csv(raw_file, index=False, encoding="utf-8-sig")
            summ.to_csv(sum_file, index=False, encoding="utf-8-sig")

            print(f"\n[BẢNG {raw_no}] DANH SÁCH GÓI TIN CHI TIẾT {label} - Mẫu 10 gói đầu:")
            print(tabulate(raw.head(10), headers="keys", tablefmt="grid", showindex=False))
            print(f"--> [✓] Đã lưu {len(raw)} gói vào file: {raw_file}")

            print(f"\n[BẢNG {sum_no}] BẢNG THỐNG KÊ TỔNG HỢP {label}:")
            print(tabulate(summ, headers="keys", tablefmt="grid", showindex=False))
            print(f"--> [✓] Đã lưu báo cáo tổng hợp vào file: {sum_file}")

        print("\n" + "=" * 85 + "\n")

    except PermissionError:
        print("\n[❌ LỖI KHÓA FILE EXCEL] Không thể ghi file CSV! Hãy ĐÓNG FILE EXCEL đang mở và chạy lại.\n")
    except Exception as e:
        print(f"\n[❌ LỖI GHI FILE]: {e}")


class WiresharkSink:
    """Đẩy gói tin (pcapng) lên Wireshark qua stdin pipe."""

    def __init__(self):
        self.proc = subprocess.Popen([WIRESHARK_PATH, "-k", "-i", "-"], stdin=subprocess.PIPE)
        self._write(pcapng_header())

    def _write(self, data):
        if self.proc.poll() is not None:
            return
        try:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()
        except OSError:
            pass

    def send(self, ts, data, comment):
        self._write(pcapng_packet(ts, data, comment))

    def close(self):
        if self.proc.poll() is None:
            self.proc.terminate()


def main():
    print(f"[+] Mở kết nối Serial {COM_PORT} ({BAUD_RATE} bps)...")
    try:
        ser = serial.Serial(COM_PORT, BAUD_RATE, timeout=0.05)
    except Exception as e:
        print(f"[-] Lỗi Serial: {e}")
        return

    print("[+] Khởi tạo Wireshark (thời gian = lúc PC nhận; exec_us nằm trong frame.comment)...")
    sink = WiresharkSink()
    parser = FrameParser()

    threading.Thread(target=udp_sender_thread, daemon=True).start()

    t0 = time.time()
    records = []
    total = 0

    print("[+] Đang nhận frame từ ESP32 (Lọc cứng Port 8080)... Nhấn Ctrl+C để Kết thúc.\n")

    try:
        while True:
            chunk = ser.read(max(1, ser.in_waiting))
            if not chunk:
                continue
            now = time.time()
            for exec_us, frame in parser.feed(chunk):
                total += 1
                sink.send(now, frame, f"capture_exec_us={exec_us}")
                test_dir = classify_test_packet(frame)
                if test_dir:
                    records.append({
                        "direction": test_dir,
                        "orig_len": len(frame),
                        "ts_sec": round(now - t0, 6),
                        "exec_us": exec_us,
                    })

    except KeyboardInterrupt:
        print("\n[!] Đã dừng thu thập dữ liệu.")

    finally:
        ser.close()
        sink.close()

    print(f"[i] Tổng số frame nhận được: {total}")

    # ================= KẾT XUẤT 4 BẢNG ĐỘC LẬP =================
    if records:
        df = pd.DataFrame(records)
        df_tx = df[df["direction"] == "TEST_TX"].drop(columns=["direction"])
        df_rx = df[df["direction"] == "TEST_RX"].drop(columns=["direction"])
        export_four_tables(df_tx, df_rx)
    else:
        print(f"[-] Không bắt được bản tin test UDP Port {UDP_PORT} nào.")


if __name__ == "__main__":
    main()
