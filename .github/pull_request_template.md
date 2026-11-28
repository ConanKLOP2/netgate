## Thay đổi

<!-- Mô tả ngắn: làm gì, vì sao. -->

## Kiểm tra

- [ ] `cargo fmt --all` và `cargo clippy --workspace --all-targets -- -D warnings` sạch
- [ ] `cargo test --workspace` xanh
- [ ] Mỗi khối `unsafe` mới có chú thích `SAFETY:`
- [ ] Hành vi mới là tùy chọn với mặc định an toàn
- [ ] Ghi rõ nếu chưa chạy trên máy thật (WFP, service, cài đặt)
- [ ] Quyết định không hiển nhiên đã ghi vào `docs/DECISIONS.md`
