# Event-Viewing - Bài Viết Phân Tích Điều Tra Số

## Thông Tin Thử Thách
- **Danh mục:** Điều tra số (Forensics)
- **Tác giả:** Venax
- **Tệp tin:** `Windows_Logs.evtx`
- **Cờ:** `picoCTF{Ev3nt_vi3wv3r_1s_a_pr3tty_us3ful_t00l_81ba3fe9}`
- **Liên kết:** [picoCTF Event-Viewing](https://play.picoctf.org/practice/challenge/456?category=4&difficulty=2&page=1)

## Tình Huống
Máy tính của nhân viên bị nhiễm phần mềm độc hại với các triệu chứng:
1. Cài đặt phần mềm từ trình cài đặt đã tải về
2. Chạy phần mềm - không có gì xảy ra
3. Mỗi lần khởi động: Cửa sổ dòng lệnh màu đen nhấp nháy → Máy tắt ngay lập tức

**Nhiệm vụ:** Tìm bằng chứng của 3 sự kiện này và trích xuất các mảnh cờ từ nhật ký hệ thống.

---

## Giải Pháp

### Bước 1: Cài Đặt Công Cụ & Chuyển Đổi Định Dạng Tệp Tin

```bash
# Cài đặt công cụ phân tích tệp nhật ký sự kiện Windows
sudo apt install libevtx-utils

# Chuyển đổi tệp nhị phân sang văn bản có thể đọc được
evtxexport Windows_Logs.evtx > log.txt
```

**Tại sao?** Tệp `.evtx` là định dạng nhị phân dạng XML - không thể đọc trực tiếp bằng lệnh `cat` hoặc trình soạn thảo văn bản.

### Bước 2: Hiểu Dòng Thời Gian Sự Kiện

Dựa trên mô tả sự cố, chúng ta cần tìm:

| Sự Kiện | Mã Định Danh Sự Kiện Windows | Điều Cần Tìm |
|---------|------------------------------|--------------|
| Cài Đặt Phần Mềm | **11707** hoặc **1033** | Nhật ký thành công của MsiInstaller |
| Chạy Phần Mềm | **4657** | Sửa đổi sổ đăng ký |
| Sự Kiện Tắt Máy | **1074** | Hệ thống khởi tạo tắt máy |

**Mã Sự Kiện 11707:** Cài đặt hoàn tất thành công
**Mã Sự Kiện 1033:** Trình cài đặt Windows đã cài đặt sản phẩm
**Mã Sự Kiện 4657:** Giá trị sổ đăng ký đã được sửa đổi
**Mã Sự Kiện 1074:** Tắt máy/khởi động lại hệ thống được khởi tạo

### Bước 3: Lọc Dữ Liệu Liên Quan Đến "Totally_Legit_Software"

```bash
grep -a15 Totally_Legit_Software log.txt > filteredLogs.txt
```

**Phân tích lệnh:**
- `grep`: Tìm kiếm mẫu
- `-a`: Xử lý tệp nhị phân như văn bản
- `15`: In 15 dòng **trước và sau** dòng khớp (dòng ngữ cảnh)
- `Totally_Legit_Software`: Tên phần mềm đáng ngờ
- `> filteredLogs.txt`: Lưu kết quả vào tệp mới

**Tại sao cần lọc?** Tệp `log.txt` rất lớn, việc lọc theo tên phần mềm giúp tập trung vào các sự kiện liên quan.

### Bước 4: Trích Xuất Cờ Từ Nhật Ký Đã Lọc

#### Phần 1: Tìm trong Mã Sự Kiện 1033 (Cài Đặt)

Trong tệp `filteredLogs.txt`, tìm Mã Sự Kiện 1033:

```
Event number                    : 75
Event identifier                : 0x00000409 (1033)
Source name                     : MsiInstaller
String: 1                       : Totally_Legit_Software
String: 2                       : 1.3.3.7
String: 5                       : cGljb0NURntFdjNudF92aTN3djNyXw==
```

🚩 **Đáng ngờ:** Chuỗi số 5 chứa chuỗi mã hóa Base64 trong siêu dữ liệu của trình cài đặt.

**Giải mã Phần 1:**
```bash
echo "cGljb0NURntFdjNudF92aTN3djNyXw==" | base64 -d
# Kết quả: picoCTF{Ev3nt_vi3wv3r_
```

#### Phần 2: Tìm trong Mã Sự Kiện 4657 (Sửa Đổi Sổ Đăng Ký)

Tiếp tục trong tệp `filteredLogs.txt`, tìm Mã Sự Kiện 4657:

```
Event number                    : 186
Event identifier                : 0x00001231 (4657)
Source name                     : Microsoft-Windows-Security-Auditing
String: 5                       : \REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
String: 6                       : Immediate Shutdown (MXNfYV9wcjN0dHlfdXMzZnVsXw==)
String: 12                      : C:\Program Files (x86)\Totally_Legit_Software\custom_shutdown.exe
```

🚩 **Đáng ngờ:**
- Khóa Run của sổ đăng ký được sửa đổi (cơ chế tồn tại lâu dài!)
- Tên giá trị: "Immediate Shutdown" kèm mã Base64
- Chương trình: `custom_shutdown.exe` - rõ ràng là thành phần phần mềm độc hại

**Giải mã Phần 2:**
```bash
echo "MXNfYV9wcjN0dHlfdXMzZnVsXw==" | base64 -d
# Kết quả: 1s_a_pr3tty_us3ful_
```

#### Phần 3: Tìm trong Mã Sự Kiện 1074 (Tắt Máy Hệ Thống)

Quay lại tệp `log.txt` gốc để tìm sự kiện tắt máy:

```bash
grep -A20 1074 log.txt
```

**Phân tích lệnh:**
- `-A20`: In 20 dòng **sau** dòng khớp
- `1074`: Mã sự kiện cho tắt máy hệ thống

**Kết quả tìm thấy:**
```
Event number                    : 200
Event identifier                : 0x00000432 (1074)
Source name                     : User32
String: 1                       : The process C:\Windows\System32\shutdown.exe initiated shutdown
String: 6                       : dDAwbF84MWJhM2ZlOX0=
String: 7                       : Other (Unplanned)
```

🚩 **Đáng ngờ:**
- Loại tắt máy: "Other (Unplanned)" - không phải người dùng tắt máy bình thường
- Chuỗi số 6 chứa mã Base64

**Giải mã Phần 3:**
```bash
echo "dDAwbF84MWJhM2ZlOX0=" | base64 -d
# Kết quả: t00l_81ba3fe9}
```

### Bước 5: Ghép Cờ

```
Phần 1 (Sự kiện 1033): picoCTF{Ev3nt_vi3wv3r_
Phần 2 (Sự kiện 4657): 1s_a_pr3tty_us3ful_
Phần 3 (Sự kiện 1074): t00l_81ba3fe9}

Cờ Cuối Cùng: picoCTF{Ev3nt_vi3wv3r_1s_a_pr3tty_us3ful_t00l_81ba3fe9}
```

---

## Phương Pháp Thay Thế: Tìm Kiếm Theo Mẫu

Nếu không biết các Mã Sự Kiện, bạn có thể tìm kiếm vét cạn mã Base64:

```bash
# Tìm tất cả chuỗi giống Base64 (từ 10 ký tự trở lên)
grep -oE '[A-Za-z0-9+/=_-]{10,}' log.txt | sort -u
```

**Giải thích Biểu Thức Chính Quy:**
- `[A-Za-z0-9+/=_-]`: Các ký tự hợp lệ trong Base64
- `{10,}`: Tối thiểu 10 ký tự (tránh kết quả dương tính giả)
- `-o`: Chỉ in phần khớp
- `sort -u`: Loại bỏ trùng lặp

Phương pháp này sẽ tiết lộ ba chuỗi Base64, sau đó giải mã như trên.

---

## Phân Tích Điều Tra Số

### Chỉ Báo Xâm Nhập

**Phần mềm độc hại:**
- Tên: "Totally_Legit_Software" (đặt tên rõ ràng đáng ngờ)
- Cài đặt được ghi trong Sự kiện 11707
- Dữ liệu Base64 được nhúng trong nhật ký của trình cài đặt MSI

**Hành vi Phần Mềm Độc Hại:**
- Cơ chế tồn tại lâu dài kích hoạt khi người dùng đăng nhập
- Thực thi `shutdown.exe` ngay sau khi khởi động
- Nhiều sự kiện tắt máy "Không Lên Kế Hoạch" (Sự kiện 1074)
- Tải trọng được mã hóa Base64 ẩn trong các trường chuỗi của nhật ký sự kiện

### Kỹ Thuật Tấn Công

**Ẩn Dữ Liệu Trong Nhật Ký Sự Kiện Windows:**
- Kẻ tấn công chia cờ/tải trọng thành 3 phần
- Mã hóa bằng Base64 để tránh phát hiện văn bản thuần túy
- Nhúng vào các trường hợp lệ của Nhật Ký Sự Kiện Windows
- Hòa trộn với các hoạt động hệ thống bình thường

Kỹ thuật này có thể được sử dụng để:
- Rò rỉ dữ liệu qua nhật ký
- Lưu trữ cấu hình máy chủ điều khiển
- Ẩn giấu dấu vết của phần mềm độc hại

---

## Bài Học Rút Ra

**Kỹ Năng Kỹ Thuật:**
- Phân tích cú pháp Nhật Ký Sự Kiện Windows bằng `evtxexport`
- Xác định các Mã Sự Kiện quan trọng (11707, 1074)
- Phát hiện các mẫu mã hóa Base64
- Sử dụng `grep` với các cờ ngữ cảnh (-A, -B, -C)

**Phương Pháp Điều Tra Số:**
1. Theo dõi dòng thời gian sự cố theo trình tự thời gian
2. Tập trung vào các Mã Sự Kiện liên quan đến hành vi quan sát được
3. Tìm kiếm các bất thường (tên đáng ngờ, định dạng dữ liệu bất thường)
4. Giải mã dữ liệu bị làm mờ (Base64, hex, v.v.)

**Bài Học An Ninh:**
- Giám sát Mã Sự Kiện 11707 cho các cài đặt phần mềm không được phép
- Điều tra các Mã Sự Kiện 1074 lặp lại (mẫu tắt máy bất thường)
- Bật ghi nhật ký dòng lệnh (Mã Sự Kiện 4688) để theo dõi thực thi tiến trình
- Nhật Ký Sự Kiện là dấu vết điều tra số có giá trị nhưng cũng có thể ẩn dữ liệu độc hại

---

## Tham Khảo Công Cụ

**Phân Tích Tệp Nhật Ký Sự Kiện:**
- `evtxexport` - Chuyển đổi định dạng sang văn bản (libevtx-utils)
- `evtxinfo` - Hiển thị siêu dữ liệu của tệp
- Trình Xem Sự Kiện Windows (giao diện đồ họa thay thế)

**Xử Lý Văn Bản:**
- `grep` - Tìm kiếm mẫu
- `base64` - Mã hóa/giải mã Base64
- `strings` - Trích xuất văn bản có thể đọc từ tệp nhị phân

**Công Cụ Nâng Cao:**
- Chainsaw - Tìm kiếm/lọc nhanh
- Hayabusa - Tạo dòng thời gian
- CyberChef - Bộ giải mã đa định dạng (giao diện web)

---

## Bảng Tham Khảo Các Mã Sự Kiện Quan Trọng

| Mã Sự Kiện | Nguồn | Mô Tả | Trường Hợp Sử Dụng |
|----------|--------|-------|----------|
| 11707 | MsiInstaller | Cài đặt thành công | Theo dõi triển khai phần mềm |
| 1074 | User32/System | Tắt máy được khởi tạo | Điều tra tắt máy cưỡng bức |
| 4688 | Security | Tạo tiến trình | Giám sát thực thi lệnh |
| 7045 | Service Control Manager | Dịch vụ được cài đặt | Phát hiện cơ chế tồn tại lâu dài |
| 4624 | Security | Đăng nhập thành công | Theo dõi truy cập người dùng |
| 4625 | Security | Đăng nhập thất bại | Phát hiện tấn công vét cạn |
| 4672 | Security | Đặc quyền được gán | Theo dõi leo thang đặc quyền |
| 104 | System | Nhật ký sự kiện bị xóa | Hoạt động chống điều tra số |

---

## Tổng Kết

Thử thách này mô phỏng một tình huống điều tra số thực tế nơi phần mềm độc hại:
- Ẩn tải trọng trong Nhật Ký Sự Kiện Windows
- Sử dụng mã hóa Base64 để làm mờ
- Phân tán dữ liệu thành nhiều phần
- Lợi dụng các sự kiện hệ thống hợp lệ để che giấu

**Cờ:** `picoCTF{Ev3nt_vi3wv3r_1s_a_pr3tty_us3ful_t00l_81ba3fe9}`