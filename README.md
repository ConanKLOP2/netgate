# netgate

Công cụ Windows viết bằng Rust: quyết định ứng dụng nào trên máy được ra internet, và quản lý lưu lượng vào/ra của máy
bằng Windows Filtering Platform (WFP).

> **Trạng thái: thử nghiệm (alpha).** Chặn theo exe, luật tạm thời, xuất/nhập, panic, allow-list và giao diện đã được
> chạy thử trên máy thật (D11, D21). Mỗi pull request chạy `scripts/e2e.ps1` với filter WFP thật trên máy ảo Windows
> Server của GitHub: TCP và UDP trên loopback IPv4/IPv6, dải cổng, luật chiều vào, nhóm luật, ghim nội dung, một kết nối
> ra internet, từ chối trong allow-list (D46), quyền cố định DNS và DHCPv4 qua IPv4 cùng ICMPv6 (D48), phạm vi địa chỉ, ICMP, luật service và gói UWP, blocklist, lịch,
> thu hồi luật cho phép có ghim (D56). **Chưa kiểm chứng:** xem mục **Kiểm thử**. Công cụ cần quyền quản trị và có
> thể ảnh hưởng đến kết nối mạng; đọc [docs/MANUAL_TEST_M3.md](docs/MANUAL_TEST_M3.md) và
> [docs/MANUAL_TEST_ALLOWLIST.md](docs/MANUAL_TEST_ALLOWLIST.md) trước khi thử.

## Hiện làm được gì

- Chặn **một file exe** theo chiều ra (`--out`, mặc định), vào (`--in`) hoặc cả hai (`--both`), IPv4 và IPv6, vĩnh viễn hoặc tạm thời (`--minutes N`).
- Mọi filter thuộc provider và sublayer riêng của netgate, nên gỡ bỏ không đụng đến luật của Windows Firewall hay phần mềm khác.
- Nút **panic** xóa toàn bộ filter của netgate. Filter nằm trong phiên WFP *dynamic*: dừng service hoặc khởi động lại máy là filter biến mất.
- CLI `netgate` (`status`, `list`, `add`, `remove`, `pin`, `apps`, `group`, `blocklist`, `stats`, `log`, `mode`, `confirm`, `panic`, `events`, `export`, `import`) và giao diện egui (xem mục **Giao diện**).
- Giao tiếp giữa CLI/giao diện và service qua named pipe cục bộ, chỉ SYSTEM và Administrators truy cập được. Không mở cổng TCP nào.

## Chưa làm / giới hạn thật

- Chế độ **allow-list** (chặn mặc định): trên máy ảo CI đã kiểm quyền cố định DNS và yêu cầu DHCPv4 qua IPv4, ICMPv6 echo (D48); chưa kiểm DHCP chiều vào, DNS và DHCPv6 qua IPv6 (xem mục bên dưới).
- Hộp hỏi "ứng dụng mới muốn ra mạng" chưa chặn trước được kết nối (WFP chỉ báo sự kiện sau khi đã quyết định).
- Luật theo **service** (`--service`) chỉ có tác dụng khi service có **SID riêng** (`sc.exe qsidtype <tên>` ra `UNRESTRICTED` hoặc `RESTRICTED`), hoặc đăng nhập bằng tài khoản ảo `NT SERVICE\<tên>`. Với service loại `NONE` (mặc định khi tạo mới), tên service không tồn tại, hoặc **per-user service** (`CDPUserSvc`, `WpnUserService`…, chạy bằng tài khoản người dùng, không bao giờ có SID service), netgate **từ chối `add`** vì luật sẽ không chặn được gì; cách bật SID: `sc.exe sidtype <tên> unrestricted` rồi khởi động lại service. `import` vẫn nhập các luật đó (để file backup khôi phục được) và cảnh báo. Luật đã lưu từ bản cũ vẫn giữ nguyên và không được kiểm lại (D57).
- Luật theo exe **không thấy được lưu lượng của `ping.exe`**: trong lần thử trên máy ảo CI, luật ICMP cho bản sao `ping.exe` không ghi nhận gói nào bị chặn (Windows gửi gói ICMP thay cho chương trình).
- Luật theo **đường dẫn exe có thể bị vượt qua** bằng cách đổi tên, chuyển chỗ hoặc thay file exe. Ghim nội dung file (mục **Ghim nội dung file**) chặn được việc *thay* file đối với luật cho phép; không giữ được luật chặn khi chương trình bị đổi tên.
- Bản build chưa ký số: Windows SmartScreen sẽ cảnh báo.

## Nhập và xuất danh sách luật

```powershell
netgate export luat.json          # ghi luật ra file (bỏ tên file thì in ra màn hình); thêm --force để ghi đè
netgate import luat.json          # nhập luật từ file, chạy từ shell có quyền admin
```

Nhập là "được cả hoặc không gì cả": một luật sai thì cả file bị từ chối, luật trùng (cùng ứng dụng, chiều, hành động,
phạm vi, mã ghim) được bỏ qua, luật đã hết hạn bị bỏ. File tối đa 1 MiB và 5000 luật; một lần nhập đi qua pipe trong một yêu cầu tối
đa 4 MiB (D17), nên đủ chỗ cho 5000 luật. Chi tiết: quyết định D8 trong [docs/DECISIONS.md](docs/DECISIONS.md).

## Phạm vi của luật chặn

`netgate add` nhận thêm các tùy chọn thu hẹp luật (mặc định không có = chặn mọi thứ của exe):

```powershell
netgate add --exe "C:\Path\App.exe" --proto tcp                  # chỉ TCP
netgate add --exe "C:\Path\App.exe" --proto tcp --port 443       # chỉ cổng đích 443
netgate add --exe "C:\Path\App.exe" --proto udp --port 5000-5010 # dải cổng đích (gồm hai đầu)
netgate add --exe "C:\Path\App.exe" --addr 203.0.113.7           # chỉ địa chỉ đích này (IPv4 hoặc IPv6)
netgate add --exe "C:\Path\App.exe" --addr 10.0.0.0/8 --addr 1.1.1.1-1.1.1.9   # khối CIDR, dải, nhiều mục (lặp --addr)
netgate add --exe "C:\Path\App.exe" --proto tcp --local-port 8000-8100 --local-addr 192.168.0.0/16
netgate add --exe "C:\Path\App.exe" --proto icmp                # ICMP (IPv4) và ICMPv6
netgate add --service Dnscache                                   # một Windows service (theo tên)
netgate add --package Microsoft.WindowsStore_8wekyb3d8bbwe       # một gói UWP (theo tên họ gói)
```

`--port` và `--local-port` cần `--proto tcp|udp` (ICMP không có cổng); các mục `--addr` là *hoặc* với nhau, các điều kiện khác là *và*; tối đa 64 mục mỗi danh sách; cổng 0 và dải ngược (A lớn hơn B) bị từ chối. Địa chỉ IPv4 chỉ áp dụng cho đường IPv4,
địa chỉ IPv6 chỉ cho đường IPv6; `--addr` toàn IPv4 đi với `--local-addr` toàn IPv6 (hoặc ngược lại) bị từ chối vì không khớp được gì (D57). `netgate list` hiển thị phạm vi của từng luật. Đã chạy thử với WFP thật (`scripts/e2e.ps1`): TCP,
UDP, IPv4/IPv6 loopback, địa chỉ đơn, dải cổng đích, cổng cục bộ chiều vào, CIDR, dải và danh sách địa chỉ, ICMP, `--local-addr` (D56). Với luật chiều **vào**, `--port` là cổng của phía đối
diện, không phải cổng đang nghe của máy. Xem quyết định D9 trong [docs/DECISIONS.md](docs/DECISIONS.md).

## Ghim nội dung file (SHA-256)

Tùy chọn, mặc định tắt, chỉ cho luật theo exe:

```powershell
netgate add --exe "C:\Path\App.exe" --allow --pin   # service tính SHA-256 của file và ghi vào luật
netgate list                                          # luật đã ghim hiện 12 ký tự đầu của mã; file không khớp hiện dòng "!"
netgate pin 3                                         # tin file hiện tại của luật 3 (sau khi bạn tự cập nhật chương trình)
netgate pin 3 <sha256>                                # chỉ nhận nếu file vẫn đúng mã bạn đã xem
```

- **Luật cho phép** không cấp quyền gì khi file ở đường dẫn đó không còn đúng mã đã ghim (bị thay, được cập nhật, bị xóa, không đọc được). Quyền được trả lại khi file đúng trở lại, hoặc khi bạn `netgate pin`.
- **Luật chặn** vẫn giữ nguyên bộ lọc và chỉ cảnh báo. Chương trình bị đổi tên hoặc chuyển chỗ vẫn thoát được luật chặn.
- Service đọc lại **toàn bộ nội dung** mọi file đã ghim theo vòng. Ở chế độ allow-list: nghỉ ít nhất 5 giây giữa hai vòng, lâu hơn nếu file lớn (để việc băm không chiếm quá khoảng 1/5 một nhân CPU). Ở chế độ block-list không có quyền nào phụ thuộc vào kết quả đọc, nên service chỉ đọc để cảnh báo: nghỉ ít nhất 20 giây, lâu hơn nếu file lớn (khoảng 1/20 một nhân CPU); vì vậy cảnh báo "file đã ghim bị đổi" có thể chậm khoảng 20 giây, lâu hơn với file rất lớn. Khi vào allow-list, mọi file được đọc lại ngay. File bị thay vẫn giữ quyền cho tới vòng kế tiếp. File bị giữ lại (oplock, ổ hỏng) quá 15 giây (8 giây khi đang chờ lệnh `pin` / `add --pin`) tính là không đọc được.
- Sau khi service khởi động, khi vào chế độ allow-list, sau khi nhập luật hoặc thêm luật kèm mã ghim sẵn, luật cho phép chỉ được cấp quyền khi file đã được đọc lại; trong lúc đó `netgate list` ghi "chưa kiểm tra". File lớn hoặc nhiều file thì chờ lâu hơn.
- Người có quyền ghi vào thư mục chứa chương trình và canh đúng lúc kiểm tra để tráo file qua lại vẫn có thể giữ quyền. Nên để chương trình được ghim trong thư mục chỉ quản trị viên ghi được.
- Một luật cho phép **không ghim** của cùng chương trình vẫn cho phép nó.
- Tối đa 256 luật ghim, file tối đa 512 MiB. Đây là so khớp nội dung, **không** kiểm tra chữ ký số.
- Với WFP thật mới kiểm luật **chặn** có ghim khi file bị đổi (D46). Luật **cho phép** có ghim và việc thu hồi quyền cũng đã kiểm với kết nối mới (D56); **chưa biết** kết nối đang mở có bị cắt khi thu hồi hay không. Chi tiết: D38 trong [docs/DECISIONS.md](docs/DECISIONS.md).

## Nhóm luật và lịch theo tuần

Tùy chọn, mặc định không có.

```powershell
netgate add --exe "C:\Path\Game.exe" --group games --days mon-fri --hours 08:00-17:00   # chặn trong giờ làm việc
netgate group list
netgate group off games          # tắt mọi luật trong nhóm (luật vẫn được lưu)
netgate group on games
netgate group remove games --yes # xóa mọi luật trong nhóm
```

- Luật chỉ có hiệu lực trong khung giờ. Luật chặn ngoài giờ không chặn; luật cho phép (ở chế độ allow-list) ngoài giờ không cấp quyền. `--days` không kèm `--hours` là cả ngày; khung qua nửa đêm (`22:00-06:00`) tính theo ngày bắt đầu.
- Lịch ghi sẵn độ lệch so với UTC lúc tạo (mặc định của máy, hoặc `--utc-offset +07:00`), vì người dùng thường đổi được múi giờ Windows. Đổi lại, lịch **không theo giờ mùa hè**. Giờ được xét theo đồng hồ hệ thống (đổi đồng hồ cần quyền).
- Service xét lại mỗi giây khi có luật theo lịch, luật có hạn hoặc việc cần thử lại (không có gì phụ thuộc thời gian thì nó ngủ tới 30 giây). Thêm hoặc gỡ bộ lọc thất bại thì được báo trong `netgate status` và thử lại.
- Với WFP thật đã kiểm bật/tắt và gỡ nhóm luật (D46). **Lịch** cũng đã kiểm, kể cả việc tự bật và tự tắt theo giờ (D56); chưa biết kết nối đang mở có bị cắt khi khung giờ bắt đầu hay không. Chi tiết: D40 trong [docs/DECISIONS.md](docs/DECISIONS.md).

## Blocklist địa chỉ

Chặn **mọi ứng dụng** kết nối tới/từ các địa chỉ trong một danh sách (IP, khối CIDR hoặc dải, mỗi dòng một mục; `#` và `;` là chú thích). Mặc định không có danh sách nào.

```powershell
netgate blocklist update ads https://example.com/list.txt                       # chỉ xem: SHA-256, số địa chỉ thêm/bớt
netgate blocklist update ads https://example.com/list.txt --sha256 <hex> --yes  # áp dụng đúng nội dung vừa xem
netgate blocklist list
netgate blocklist off ads                                                       # tắt (giữ danh sách)
netgate blocklist on ads                                                        # bật lại
netgate blocklist remove ads --yes
```

- Nguồn là URL HTTPS hoặc một file cục bộ. URL được tải bằng chính CLI (không phải service), **chỉ HTTPS**, kiểm chứng chỉ của Windows. SHA-256 bảo đảm nội dung áp dụng là nội dung đã xem; **không** kiểm chữ ký số của danh sách.
- Không tự cập nhật: muốn mới thì chạy lại `update`.
- Để danh sách không cắt mạng: địa chỉ nội bộ, loopback, link-local, multicast bị bỏ qua; mục rộng hơn /8 (IPv4) hoặc /16 (IPv6) bị bỏ qua; danh sách phủ quá một phần tư IPv4 (hoặc một phần tám vùng IPv6 công cộng `2000::/3`) bị từ chối. Blocklist **không chặn kết nối đi ra tới cổng 53**, nên phân giải tên thường vẫn chạy kể cả khi danh sách chứa máy chủ DNS đang dùng (DNS mã hóa DoH/DoT tới máy chủ nằm trong danh sách thì vẫn bị chặn; chiều vào bị chặn ở mọi cổng); loopback và địa chỉ nội bộ không chặn được. DHCP unicast tới máy chủ có địa chỉ công cộng nằm trong danh sách vẫn bị chặn.
- Tối đa 2 MiB và 10000 mục mỗi danh sách; mọi luật cộng lại tối đa 20000 địa chỉ. `netgate export` không xuất blocklist (tải lại từ nguồn). Danh sách tên miền (kể cả dạng file hosts) không dùng được: WFP lọc theo địa chỉ.
- Thay danh sách: luật mới có hiệu lực trước khi gỡ luật cũ; nếu một luật mới lỗi thì giữ nguyên danh sách cũ.
- Đã chạy với WFP thật trên máy ảo CI, gồm tải một danh sách qua HTTPS ở bước xem trước (D56); chiều vào và IPv6 của blocklist chưa kiểm. Chi tiết: D41 trong [docs/DECISIONS.md](docs/DECISIONS.md).

## Ứng dụng chưa có luật

Tùy chọn, **mặc định tắt**. Khi bật, service ghi lại các chương trình chưa có luật để bạn quyết định, kể cả khi giao diện đóng. Nó chỉ ghi nhận: không bao giờ tự cho phép hay tự chặn.

```powershell
netgate apps on                  # bắt đầu theo dõi
netgate apps                     # xem danh sách (thêm --ignored để xem mục đã bỏ qua)
netgate add --exe "C:\Path\App.exe" --allow --pin   # quyết định cho từng chương trình
netgate apps ignore "C:\Path\App.exe"               # ẩn khỏi danh sách (không tạo luật)
netgate apps unignore "C:\Path\App.exe"
netgate apps clear               # quên danh sách
netgate apps off
```

- Hai nguồn: kết nối bị chặn (sự kiện WFP) và bảng kết nối TCP đọc 3 giây một lần. **Danh sách không đầy đủ:** kết nối quá ngắn và UDP không được thấy. Kết nối đầu tiên của một ứng dụng không giữ lại được để hỏi.
- Trong giao diện (mục ứng dụng mới): **Cho phép** (bấm hai lần, chiều đi ra, có thể ghim), **Chặn**, **Bỏ qua**. `svchost.exe` không có nút Cho phép; hãy dùng luật theo service. Đường dẫn có ký tự vô hình hoặc đảo chiều chữ được hiện thành `\u{..}` và cũng không có nút Cho phép.
- Luật cho phép chỉ có tác dụng ở chế độ allow-list, nên có thể duyệt trước rồi mới bật chế độ đó.
- Lưu ở `%ProgramData%\netgate\apps.json` (chỉ SYSTEM và Administrators): đường dẫn chương trình, thời điểm và số lần; không lưu địa chỉ đích. Tối đa 500 chương trình (32 mỗi thư mục) và 256 mục bỏ qua. Người dùng thường vẫn có thể làm đầy danh sách bằng cách chạy nhiều chương trình từ nhiều thư mục.
- Chương trình mới được lưu trong vòng một phút; khi chỉ có số lần và thời điểm thay đổi thì 10 phút lưu một lần (ghi lỗi thì thử lại sau một phút), nên nếu service bị tắt hoặc gặp sự cố có thể mất khoảng 10 phút số đếm gần nhất.
- Chưa chạy với service thật. Chi tiết: D39 trong [docs/DECISIONS.md](docs/DECISIONS.md).

## Thống kê và file nhật ký

```powershell
netgate stats          # số kết nối bị chặn theo từng chương trình
netgate stats clear
netgate log on         # ghi sự kiện kết nối và các thay đổi ra file (mặc định tắt)
netgate log status
netgate log off
```

- Thống kê đếm theo sự kiện WFP, giữ trong bộ nhớ của service (mất khi khởi động lại), tối đa 300 chương trình. Cột "bởi netgate" tách các lần chặn do filter của netgate khỏi Windows Firewall hay phần mềm khác. Kết nối được phép chỉ đếm được khi Windows bật audit; **không đo dung lượng**.
- Khi giao diện không mở, và cả file nhật ký lẫn theo dõi ứng dụng đều tắt, service gom sự kiện tới 30 giây mới đếm, nên thời điểm trong thống kê có thể trễ tới 30 giây.
- File nhật ký (gỡ cài đặt giữ lại nó, trừ khi dùng `-RemoveConfig`): `%ProgramData%\netgate\logs\netgate.log` (chỉ SYSTEM và Administrators đọc được), mỗi dòng một JSON, tối đa 5 MiB mỗi file và 4 file cũ. File chứa **địa chỉ đích** của các kết nối bị chặn (và cả kết nối được phép nếu Windows bật audit). Chương trình bất kỳ tạo ra nhiều kết nối bị chặn có thể đẩy dòng cũ ra ngoài, nên đây không phải bằng chứng kiểm toán.
- Với WFP thật đã kiểm: sự kiện chặn được gắn đúng số luật hoặc "(no rule)" và được đếm là "bởi netgate". File nhật ký mới kiểm bằng test. Chi tiết: D42 và D46 trong [docs/DECISIONS.md](docs/DECISIONS.md).

## Chế độ allow-list (chặn mặc định)

> **CẢNH BÁO: chế độ này chặn TOÀN BỘ lưu lượng mạng, trừ loopback, DHCP, DNS, ICMPv6 và các ứng dụng có luật cho phép.
> Nó có thể cắt máy bạn khỏi mạng và mới được kiểm chứng một phần. Hãy thử trên máy ảo hoặc khi có đường vào thứ hai
> (ví dụ phát wifi từ điện thoại). Làm theo [docs/MANUAL_TEST_ALLOWLIST.md](docs/MANUAL_TEST_ALLOWLIST.md).**

```powershell
netgate add --exe "C:\Path\App.exe" --allow     # luật cho phép (mặc định vẫn là chặn); chưa có tác dụng ở chế độ block_list
netgate mode allow_list --yes                   # bật; thiếu --yes chỉ in cảnh báo và thoát với mã 2
netgate confirm                                 # PHẢI chạy trong 60 giây, nếu không service tự quay về block_list
netgate mode block_list                         # tắt
netgate panic                                   # xóa mọi filter và mọi luật, về block_list
```

An toàn: không xác nhận trong 60 giây thì tự khôi phục; đóng cửa sổ service hoặc khởi động lại máy cũng khôi phục (phiên WFP
dynamic); chế độ này không bao giờ tự bật khi service khởi động, trừ khi bạn đặt `allow_list_at_start` trong file cấu hình.
Kết nối đầu tiên của một ứng dụng mới luôn thất bại (WFP không giữ kết nối để hỏi). Chi tiết: quyết định D10 trong
[docs/DECISIONS.md](docs/DECISIONS.md).

## Giao diện

Chạy `netgate-ui.exe` **với quyền quản trị** (shortcut "netgate" trong Start menu do installer tạo đã tự xin quyền; không
có quyền thì giao diện báo "access denied"). Giao diện có:

- Ô **Ghim nội dung file** khi thêm luật; chương trình ghim không khớp hiện phía trên bảng luật, nút **Tin file mới** cần bấm hai lần.
- Bảng luật, tab nhật ký kết nối (lọc, tạm dừng, thời gian theo giờ máy), danh sách ứng dụng mới thấy.
- Thêm luật chặn hoặc cho phép (Enter gửi form); nút **Xóa** cần bấm hai lần; **PANIC** hỏi xác nhận và nói rõ sẽ xóa bao
  nhiêu luật (Enter xác nhận, Esc hủy).
- Panel **Chế độ**: vào allow-list qua hộp thoại cảnh báo ("Tôi hiểu"), rồi nút **Giữ** với đếm ngược 60 giây; có nút quay
  về block-list.
- Từ một dòng nhật ký: nút **Chặn**, hoặc chuột phải vào ứng dụng (dùng trong form, sao chép đường dẫn, cho phép).
- Đóng cửa sổ khi allow-list đang chờ xác nhận sẽ hỏi lại ("Giữ cửa sổ" / "Vẫn đóng"): service vẫn tự quay về block-list.
- Cảnh báo màu đỏ khi có luật không được áp dụng lúc khởi động, khi PANIC làm dở, khi allow-list không vào được lúc khởi động.
- Sau mỗi lệnh, các nút chờ trạng thái mới từ service (tối đa 3 giây) để một cú bấm đúp không thêm luật hai lần.
- Mất kết nối: banner có hướng dẫn, các nút bị khóa, số liệu cũ bị xóa. Menu **Ngôn ngữ** (Tự động, English, Tiếng Việt).
- Icon khay hệ thống là tùy chọn (mục bên dưới).
- Giao diện vẽ bằng DirectX 12 và ưu tiên GPU tiết kiệm điện để tốn ít RAM. Nếu không khởi động được, hoặc GPU không hỗ trợ DirectX 12, nó tự thử lại một lần với cấu hình đầy đủ (DirectX 12, Vulkan, OpenGL). Có thể tự chọn bằng biến môi trường `WGPU_BACKEND` (ví dụ `vulkan`) và `WGPU_POWER_PREF` (`low` hoặc `high`).
- Khi mạng yên, nhật ký và thông báo chặn có thể trễ tối đa 3 giây; có kết nối mới thì trở lại nhịp 1 giây. Khi cửa sổ thu nhỏ hoặc ẩn, nhịp là 5 giây.

## Biểu tượng khay và thông báo

Trong tab **Log** của giao diện, mặc định cả hai đều tắt:

- **Biểu tượng ở khay hệ thống:** thu nhỏ sẽ ẩn cửa sổ; bấm biểu tượng để mở lại; menu có Mở, Chương trình bị chặn gần nhất, Thoát. Đóng cửa sổ vẫn thoát netgate.
- **Thông báo khi một chương trình bị chặn:** chỉ trong chế độ allow-list, cho chương trình chưa có luật; mỗi chương trình tối đa một lần trong 10 phút, tất cả cộng lại tối đa một lần trong 15 giây. Bấm thông báo mở cửa sổ hỏi; **cho phép chiều ra 10 phút** cần thêm một cú bấm trong cửa sổ đó, hết giờ luật tự gỡ. Không có nút này cho `svchost.exe`, đường dẫn có ký tự ẩn và chương trình có luật ghim nội dung. Vì có giới hạn tần suất, một chương trình liên tục đổi đường dẫn có thể làm lỡ thông báo của chương trình khác; tab Log và Thống kê vẫn đầy đủ.
- Netgate phải đang chạy thì mới có thông báo (giao diện chạy quyền admin và không tự khởi động cùng Windows; riêng service thì bật được, xem mục **Bộ cài MSI**).
- Đã thử trên máy thật: thu nhỏ, mở lại từ biểu tượng, cửa sổ khi bấm thông báo (gửi message thẳng vào cửa sổ, giao diện **không** chạy quyền admin, service không chạy). **Chưa thử:** thông báo hiện thật khi có kết nối bị chặn, và biểu tượng khi giao diện chạy quyền admin. Chi tiết: D43 trong [docs/DECISIONS.md](docs/DECISIONS.md).

## Khóa giao diện bằng mật khẩu

Tùy chọn, **mặc định tắt**. Đặt, đổi hoặc gỡ mật khẩu (4 đến 128 ký tự) bằng nút **Khóa bằng mật khẩu...** trong tab **Log**; đổi và gỡ cần mật khẩu hiện tại.

- **Đây không phải ranh giới bảo mật.** Nó chỉ ngăn người khác thao tác trên cửa sổ đang mở: mọi quản trị viên vẫn dùng được `netgate.exe` hoặc xóa tệp mật khẩu.
- Khi đã đặt mật khẩu, giao diện khóa lúc khởi động, khi thu nhỏ hoặc ẩn vào khay, sau 5 phút không có thao tác trong cửa sổ, và khi bấm **Khóa ngay**.
- Đang khóa: vẫn xem được luật, nhật ký, thống kê và đổi ngôn ngữ; có thể tắt (không bật) biểu tượng khay và thông báo; không lệnh nào được gửi tới service, **trừ PANIC**. Vì nút **Giữ** của allow-list cũng bị khóa, không mở khóa kịp trong 60 giây thì service tự quay về block-list.
- Đặt mật khẩu **lần đầu** chỉ được khi giao diện đang kết nối với service (service tạo và bảo vệ thư mục lưu). Nhiều cửa sổ netgate dùng chung mật khẩu: cửa sổ đang chạy đọc lại tệp vài giây một lần và trước mỗi lệnh, thấy mật khẩu mới hoặc đã đổi thì khóa, thấy tệp đã bị gỡ thì mở khóa.
- Nhập sai thì phải chờ lâu dần (1, 2, 4... tối đa 30 giây; khởi động lại giao diện thì đếm lại).
- Lưu ở `%ProgramData%\netgate\ui-lock.json` (thư mục chỉ quản trị viên ghi được, do service tạo): chỉ có muối và mã PBKDF2-HMAC-SHA256 (600000 vòng). Quên mật khẩu hoặc tệp hỏng: xóa tệp bằng PowerShell quản trị, rồi bấm **Mở khóa** / **Kiểm tra lại** hoặc mở lại giao diện.
- Mới kiểm bằng test không cần cửa sổ; **chưa thử trên cửa sổ thật** với thư mục ProgramData thật.

## Kiểm thử

```powershell
.\scripts\check.ps1 -Jobs 4                     # trước khi commit: fmt, clippy, test, kiểm script, audit (nếu đã cài)
cargo test --workspace                          # logic, giao thức và test giao diện không cần cửa sổ
.\scripts\e2e.ps1                               # E2E trên máy thật (PowerShell quản trị, sau cargo build --release)
.\scripts\e2e.ps1 -IncludeAllowList             # thêm phần allow-list: có thể cắt mạng tới khoảng một phút
$env:NETGATE_UI_SNAPSHOTS = "$PWD\snaps"; cargo test -p netgate-ui render_tests -- --test-threads=1   # ảnh PNG các màn hình
```

Các tùy chọn `-IncludeBlocklist` (chặn địa chỉ thử cho mọi ứng dụng), `-IncludeServiceAndPackage` (tạo service và
profile AppContainer thử) và `-IncludeConfirmedAllowList` mặc định tắt, dành cho máy bỏ đi như máy ảo CI; đọc phần đầu
script trước khi dùng.

`e2e.ps1` chỉ chặn các bản sao riêng (curl và chương trình thử `netprobe`, build bằng
`cargo build --release -p netgate --example netprobe`), dùng thư mục cấu hình riêng và phiên WFP dynamic. Máy chủ thử nằm
trên loopback; thêm `-Internet` mới gọi ra `https://github.com`. Báo cáo ở `target\e2e\report.txt`. Sự kiện kết nối
(`netgate events`) được WFP giao theo lô nên có thể đến trễ (D26). Test giao diện (`render_tests`) vẽ mọi màn hình với dữ
liệu giả (D22). Nếu đóng cửa sổ `e2e.ps1` giữa chừng, hãy tự kết thúc `netgate-service.exe` còn sót lại.

**Chưa kiểm chứng với WFP thật:** DHCP chiều vào, DNS và DHCPv6 qua IPv6; IPv6 và chiều vào với máy khác; blocklist chiều
vào và IPv6; kết nối đang mở có bị cắt khi thu hồi ghim, bật blocklist hay đến giờ của lịch (thêm luật chặn thì kết nối
loopback đang mở bị cắt, D56). Trên giao diện thật quyền admin: thông báo bị chặn, icon
khay, khóa mật khẩu, đồng hồ đếm ngược allow-list. Bộ cài: chứng chỉ ký thật, hộp UAC của shortcut, khởi động lại máy.

## Dùng thử

```powershell
cargo build --release
.\scripts\install.ps1 -WhatIf     # xem trước mọi bước
```

Chi tiết cài đặt và gỡ cài đặt: [docs/INSTALL.md](docs/INSTALL.md). Thiết kế: [docs/DESIGN.md](docs/DESIGN.md).
Quyết định: [docs/DECISIONS.md](docs/DECISIONS.md). Quy tắc làm việc: [AGENTS.md](AGENTS.md).

## Bộ cài MSI và service Windows

Bản phát hành có file `.msi`: cài vào `%ProgramFiles%\netgate` và đăng ký service **netgate**. Sau khi cài, không có
gì tự chạy; bạn tự bật (PowerShell quyền admin):

```powershell
Start-Service netgate
& "$env:ProgramFiles\netgate\netgate-service.exe" autostart on
```

Dừng service là mọi filter của netgate biến mất. Gỡ bộ cài giữ lại luật và nhật ký trong `%ProgramData%\netgate`. Bản
phát hành chỉ được ký số khi kho mã có chứng chỉ; netgate không kèm chứng chỉ nào. Chi tiết: `docs/INSTALL.md`.

## Cấu trúc

| Thư mục | Nội dung |
|---|---|
| `crates/core` | mô hình luật, kiểm tra đường dẫn, cấu hình JSON ghi nguyên tử, giao thức IPC, client pipe (API Windows chỉ dùng để kiểm tra phía server của pipe) |
| `crates/wfp` | lớp `unsafe` mỏng trên WFP, mọi khối `unsafe` có chú thích `SAFETY` |
| `crates/service` | service chạy quyền admin, giữ phiên WFP và named pipe |
| `crates/cli` | lệnh `netgate` |
| `crates/ui` | giao diện egui |

## Giấy phép

Bảo lưu mọi quyền (All Rights Reserved), xem [LICENSE](LICENSE). Các công cụ tham khảo (simplewall, Portmaster, OpenSnitch, TinyWall, Fort Firewall) chỉ lấy ý tưởng, không sao chép mã.
