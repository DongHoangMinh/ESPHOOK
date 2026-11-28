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
#   Header chung (8B): sync=0x5AA5 (u16) | type (u8) | dir (u8) | seq (u32)
#   DATA (0x01): header | ts_us (i64) | len (u16) | data[len]
#   TIME (0x02): header | exec_us (u32)
SYNC = b"\xa5\x5a"
FRAME_TYPE_DATA = 0x01
FRAME_TYPE_TIME = 0x02
HDR_FMT = "<HBBI"
HDR_SIZE = 8
DATA_EXT_FMT = "<qH"
DATA_HDR_SIZE = HDR_SIZE + 10
TIME_FRAME_SIZE = HDR_SIZE + 4
MAX_FRAME = 2000
PENDING_MAX = 256           # Số gói DATA tối đa chờ bản tin TIME
PENDING_TIMEOUT_S = 0.5     # Quá thời gian này mà không có TIME -> đẩy Wireshark không kèm thời gian
DIR_NAME = {0: "RX", 1: "TX"}


# ---------- Ghi PCAPNG (để gắn comment thời gian + hướng gói vào Wireshark) ----------
def _pad4(b):
    return b + b"\x00" * (-len(b) % 4)


def _block(block_type, body):
    total = 12 + len(body)
    return struct.pack("<II", block_type, total) + body + struct.pack("<I", total)


def pcapng_header():
    shb = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    name = b"esp32_wifi"
    opts = struct.pack("<HH", 2, len(name)) + _pad4(name) + struct.pack("<HH", 0, 0)
    idb = _block(0x00000001, struct.pack("<HHI", 1, 0, 65535) + opts)  # LINKTYPE_ETHERNET
    return shb + idb


def pcapng_packet(ts_us, data, direction, comment=None):
    """Enhanced Packet Block: timestamp (us), epb_flags (hướng), opt_comment."""
    opts = struct.pack("<HHI", 2, 4, 1 if direction == 0 else 2)  # 1=inbound, 2=outbound
    if comment:
        c = comment.encode()
        opts += struct.pack("<HH", 1, len(c)) + _pad4(c)
    opts += struct.pack("<HH", 0, 0)
    body = struct.pack("<IIIII", 0, (ts_us >> 32) & 0xFFFFFFFF, ts_us & 0xFFFFFFFF,
                       len(data), len(data)) + _pad4(data) + opts
    return _block(0x00000006, body)


class FrameParser:
    """Tách bản tin DATA/TIME từ luồng byte Serial, tự đồng bộ lại theo SYNC."""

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
            _, ftype, direction, seq = struct.unpack_from(HDR_FMT, buf, 0)

            if direction not in DIR_NAME:
                del buf[:1]
                continue

            if ftype == FRAME_TYPE_DATA:
                if len(buf) < DATA_HDR_SIZE:
                    break
                ts_us, length = struct.unpack_from(DATA_EXT_FMT, buf, HDR_SIZE)
                if length < 14 or length > MAX_FRAME or ts_us < 0:
                    del buf[:1]
                    continue
                end = DATA_HDR_SIZE + length
                if len(buf) < end:
                    break
                out.append(("DATA", seq, direction, ts_us, bytes(buf[DATA_HDR_SIZE:end])))
                del buf[:end]
            elif ftype == FRAME_TYPE_TIME:
                if len(buf) < TIME_FRAME_SIZE:
                    break
                (exec_us,) = struct.unpack_from("<I", buf, HDR_SIZE)
                if exec_us > 1_000_000:
                    del buf[:1]
                    continue
                out.append(("TIME", seq, direction, exec_us))
                del buf[:TIME_FRAME_SIZE]
            else:
                del buf[:1]
        return out

def udp_sender_thread():
    """Luồng phụ: Tự động phát dữ liệu UDP từ PC sang ESP32 (Tạo tải Test RX)"""
    time.sleep(3)
    print("\n[>>>] BẮT ĐẦU PHÁT LUỒNG UDP SANG ESP32 (TẠO TẢI TEST RX)...")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    
    test_sizes = [32, 64, 128, 256, 512, 1024, 1400]
    for size in test_sizes:
        payload = b"A" * size
        print(f"      -> Bắn 50 gói kích thước {size} bytes...")
        for _ in range(50):
            sock.sendto(payload, (ESP32_IP, UDP_PORT))
            time.sleep(0.02)
        time.sleep(0.5)
        
    sock.close()
    print("[✓] Đã hoàn thành kịch bản phát UDP từ PC.\n")

def classify_test_packet(payload, direction):
    """Trả về TEST_TX / TEST_RX nếu là bản tin UDP port test, ngược lại None."""
    if len(payload) < 42 or payload[12:14] != b"\x08\x00" or payload[23] != 17:
        return None
    src_port, dst_port = struct.unpack(">HH", payload[34:38])
    if UDP_PORT not in (src_port, dst_port):
        return None
    if direction == 1 and payload[26:30] == ESP32_IP_BYTES:
        return "TEST_TX"
    if direction == 0 and payload[30:34] == ESP32_IP_BYTES:
        return "TEST_RX"
    return None

def process_stream_data(df, direction):
    """Xử lý dữ liệu thô và tạo thống kê cho một chiều (TX hoặc RX)"""
    if df is None or df.empty:
        return None, None

    # 1. Chuẩn hóa Bảng Chi tiết từng gói tin (Raw Table)
    raw_df = df.copy().reset_index(drop=True)
    raw_df["STT"] = raw_df.index + 1
    raw_df = raw_df[["STT", "orig_len", "ts_sec", "latency_us"]]
    raw_df.columns = ["STT", "Kich_Thuoc_Bytes", "Thoi_Gian_Sec", "Do_Tre_us"]

    # 2. Thống kê Gom nhóm theo Kích thước gói (Summary Table)
    summary_df = (
        raw_df.groupby("Kich_Thuoc_Bytes")["Do_Tre_us"]
        .agg(
            So_Lan_Thu="count",
            Min_us="min",
            Max_us="max",
            Trung_Binh_us="mean",
            Do_Lech_Chuan_us="std",
        )
        .reset_index()
    )
    summary_df["Trung_Binh_us"] = summary_df["Trung_Binh_us"].round(2)
    summary_df["Do_Lech_Chuan_us"] = summary_df["Do_Lech_Chuan_us"].round(2)

    return raw_df, summary_df

def export_four_tables(df_tx, df_rx):
    """Kết xuất đúng 4 Bảng dữ liệu ra Console và lưu 4 File CSV"""
    tx_raw, tx_sum = process_stream_data(df_tx, "TX")
    rx_raw, rx_sum = process_stream_data(df_rx, "RX")

    try:
        print("\n" + "=" * 85)
        print("           BÁO CÁO THỐNG KÊ CHI TIẾT VÀ TỔNG HỢP 4 BẢNG (TEST TX / RX)")
        print("=" * 85)

        # ------------------- CHIỀU TEST_TX -------------------
        if tx_raw is not None:
            tx_raw.to_csv("hook_latency_test_tx_raw.csv", index=False, encoding="utf-8-sig")
            tx_sum.to_csv("hook_latency_test_tx_summary.csv", index=False, encoding="utf-8-sig")

            print("\n[BẢNG 1] DANH SÁCH GÓI TIN CHI TIẾT CHIỀU PHÁT (TEST_TX RAW - Mẫu 10 gói đầu):")
            print(tabulate(tx_raw.head(10), headers="keys", tablefmt="grid", showindex=False))
            print(f"--> [✓] Đã lưu 100% ({len(tx_raw)} gói) vào file: hook_latency_test_tx_raw.csv")

            print("\n[BẢNG 3] BẢNG THỐNG KÊ TỔNG HỢP CHIỀU PHÁT (TEST_TX SUMMARY):")
            print(tabulate(tx_sum, headers="keys", tablefmt="grid", showindex=False))
            print("--> [✓] Đã lưu báo cáo tổng hợp vào file: hook_latency_test_tx_summary.csv")
        else:
            print("\n[-] Không có dữ liệu luồng TEST_TX.")

        # ------------------- CHIỀU TEST_RX -------------------
        if rx_raw is not None:
            rx_raw.to_csv("hook_latency_test_rx_raw.csv", index=False, encoding="utf-8-sig")
            rx_sum.to_csv("hook_latency_test_rx_summary.csv", index=False, encoding="utf-8-sig")

            print("\n[BẢNG 2] DANH SÁCH GÓI TIN CHI TIẾT CHIỀU NHẬN (TEST_RX RAW - Mẫu 10 gói đầu):")
            print(tabulate(rx_raw.head(10), headers="keys", tablefmt="grid", showindex=False))
            print(f"--> [✓] Đã lưu 100% ({len(rx_raw)} gói) vào file: hook_latency_test_rx_raw.csv")

            print("\n[BẢNG 4] BẢNG THỐNG KÊ TỔNG HỢP CHIỀU NHẬN (TEST_RX SUMMARY):")
            print(tabulate(rx_sum, headers="keys", tablefmt="grid", showindex=False))
            print("--> [✓] Đã lưu báo cáo tổng hợp vào file: hook_latency_test_rx_summary.csv")
        else:
            print("\n[-] Không có dữ liệu luồng TEST_RX.")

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

    def send(self, ts_us, data, direction, comment):
        self._write(pcapng_packet(ts_us, data, direction, comment))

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

    print("[+] Khởi tạo Wireshark (pcapng, thời gian capture nằm trong cột frame.comment)...")
    sink = WiresharkSink()
    parser = FrameParser()

    threading.Thread(target=udp_sender_thread, daemon=True).start()

    pending = {}          # seq -> (direction, ts_us, data, host_arrival_time)
    host_base_us = None   # Ánh xạ esp_timer -> giờ PC để Wireshark hiển thị thời gian thực
    records = []
    stats = {"data": 0, "time": 0, "no_time": 0, "orphan_time": 0, "seq_min": None, "seq_max": None}

    def emit(seq, direction, ts_us, data, exec_us):
        comment = f"seq={seq} dir={DIR_NAME[direction]} capture_exec_us={exec_us if exec_us is not None else 'N/A'}"
        sink.send(host_base_us + ts_us, data, direction, comment)
        if exec_us is None:
            return
        test_dir = classify_test_packet(data, direction)
        if test_dir:
            records.append({
                "direction": test_dir,
                "orig_len": len(data),
                "ts_sec": round(ts_us / 1e6, 6),
                "latency_us": exec_us,
            })

    print("[+] Đang nhận DATA/TIME từ ESP32 (Lọc cứng Port 8080)... Nhấn Ctrl+C để Kết thúc.\n")

    try:
        while True:
            chunk = ser.read(max(1, ser.in_waiting))
            now = time.time()
            for frame in parser.feed(chunk) if chunk else ():
                kind, seq, direction = frame[0], frame[1], frame[2]
                if kind == "DATA":
                    ts_us, data = frame[3], frame[4]
                    if host_base_us is None:
                        host_base_us = int(now * 1e6) - ts_us
                    stats["data"] += 1
                    stats["seq_min"] = seq if stats["seq_min"] is None else min(stats["seq_min"], seq)
                    stats["seq_max"] = seq if stats["seq_max"] is None else max(stats["seq_max"], seq)
                    pending[seq] = (direction, ts_us, data, now)
                else:  # TIME
                    exec_us = frame[3]
                    item = pending.pop(seq, None)
                    if item is None:
                        stats["orphan_time"] += 1  # DATA bị drop trên ESP32
                        continue
                    stats["time"] += 1
                    emit(seq, item[0], item[1], item[2], exec_us)

            # Gói DATA chờ TIME quá lâu (TIME bị drop) -> vẫn đẩy lên Wireshark
            if pending:
                stale = [s for s, it in pending.items() if now - it[3] > PENDING_TIMEOUT_S]
                if len(pending) - len(stale) > PENDING_MAX:
                    stale = sorted(pending)[: len(pending) - PENDING_MAX]
                for s in stale:
                    d, ts_us, data, _ = pending.pop(s)
                    stats["no_time"] += 1
                    emit(s, d, ts_us, data, None)

    except KeyboardInterrupt:
        print("\n[!] Đã dừng thu thập dữ liệu.")

    finally:
        ser.close()
        sink.close()

    if stats["seq_min"] is not None:
        expected = stats["seq_max"] - stats["seq_min"] + 1
        print(f"[i] DATA nhận: {stats['data']} | ghép TIME: {stats['time']} | thiếu TIME: {stats['no_time'] + len(pending)}"
              f" | TIME mồ côi: {stats['orphan_time']} | drop trên ESP32 (lỗ seq): {expected - stats['data']}")

    # ================= KẾT XUẤT 4 BẢNG ĐỘC LẬP =================
    if records:
        df = pd.DataFrame(records)
        df_tx = df[df["direction"] == "TEST_TX"].drop(columns=["direction"])
        df_rx = df[df["direction"] == "TEST_RX"].drop(columns=["direction"])
        export_four_tables(df_tx, df_rx)
    else:
        print("[-] Không bắt được bản tin test UDP Port 8080 nào.")

if __name__ == "__main__":
    main()
