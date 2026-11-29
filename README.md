# netgate

Công cụ Windows viết bằng Rust: quyết định ứng dụng nào trên máy được ra internet, và quản lý lưu lượng vào/ra của máy
bằng Windows Filtering Platform (WFP).

> **Trạng thái: thử nghiệm (alpha).** Mã nguồn đã có và qua kiểm tra tự động (build, clippy, test logic), nhưng **chưa được
> chạy kiểm chứng trên máy thật**. Công cụ cần quyền quản trị và có thể ảnh hưởng đến kết nối mạng. Hãy đọc
> [docs/MANUAL_TEST_M2.md](docs/MANUAL_TEST_M2.md) và [docs/MANUAL_TEST_M3.md](docs/MANUAL_TEST_M3.md) trước khi thử.

## Hiện làm được gì

- Chặn **một file exe** theo chiều ra, vào hoặc cả hai (IPv4 và IPv6), vĩnh viễn hoặc tạm thời (N phút).
- Mọi filter thuộc provider và sublayer riêng của netgate, nên gỡ bỏ không đụng đến luật của Windows Firewall hay phần mềm khác.
- Nút **panic** xóa toàn bộ filter của netgate. Filter nằm trong phiên WFP *dynamic*: dừng service hoặc khởi động lại máy là filter biến mất.
- CLI `netgate` (`status`, `list`, `add`, `remove`, `mode`, `panic`, `events`, `export`, `import`), giao diện egui (luật, nhật ký kết nối, ứng dụng đã thấy).
- Giao tiếp giữa CLI/giao diện và service qua named pipe cục bộ, chỉ SYSTEM và Administrators truy cập được. Không mở cổng TCP nào.

## Chưa làm / giới hạn thật

- Chế độ **allow-list** (chặn mặc định) chưa có: cần luật cho phép cố định DHCP, DNS, loopback để không cắt mạng của bạn.
- Hộp hỏi "ứng dụng mới muốn ra mạng" chưa chặn trước được kết nối (WFP chỉ báo sự kiện sau khi đã quyết định).
- Luật theo giao thức, cổng, địa chỉ, theo gói UWP hoặc service chưa được áp dụng; nhập/xuất danh sách luật chưa có.
- Luật theo **đường dẫn exe có thể bị vượt qua** bằng cách đổi tên hoặc thay file exe. Đây là hạn chế của cách làm này.
- Bản build chưa ký số: Windows SmartScreen sẽ cảnh báo.

## Nhập và xuất danh sách luật

```powershell
netgate export luat.json          # ghi luật ra file (bỏ tên file thì in ra màn hình); thêm --force để ghi đè
netgate import luat.json          # nhập luật từ file, chạy từ shell có quyền admin
```

Nhập là "được cả hoặc không gì cả": một luật sai thì cả file bị từ chối, luật trùng (cùng ứng dụng, chiều, hành động,
phạm vi) được bỏ qua, luật đã hết hạn bị bỏ. File tối đa 1 MiB và 5000 luật; một lần nhập qua pipe chỉ chứa được vài trăm luật
(giới hạn 64 KiB), file lớn hơn cần chia nhỏ. Chi tiết: quyết định D8 trong [docs/DECISIONS.md](docs/DECISIONS.md).

## Dùng thử

```powershell
cargo build --release
.\scripts\install.ps1 -WhatIf     # xem trước mọi bước
```

Chi tiết cài đặt và gỡ cài đặt: [docs/INSTALL.md](docs/INSTALL.md). Thiết kế: [docs/DESIGN.md](docs/DESIGN.md).
Quyết định: [docs/DECISIONS.md](docs/DECISIONS.md). Quy tắc làm việc: [AGENTS.md](AGENTS.md).

## Cấu trúc

| Thư mục | Nội dung |
|---|---|
| `crates/core` | mô hình luật, kiểm tra đường dẫn, cấu hình JSON ghi nguyên tử, giao thức IPC (không phụ thuộc Windows) |
| `crates/wfp` | lớp `unsafe` mỏng trên WFP, mọi khối `unsafe` có chú thích `SAFETY` |
| `crates/service` | service chạy quyền admin, giữ phiên WFP và named pipe |
| `crates/cli` | lệnh `netgate` |
| `crates/ui` | giao diện egui |

## Giấy phép

MIT, xem [LICENSE](LICENSE). Các công cụ tham khảo (simplewall, Portmaster, OpenSnitch, TinyWall, Fort Firewall) chỉ lấy ý tưởng, không sao chép mã.
