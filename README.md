# HQK-v1 — Hybrid PQC–QKD Key Establishment Simulator

Chương trình mô phỏng giao thức thiết lập khóa kết hợp hậu lượng tử và phân phối khóa lượng tử (**HQK-v1**: bắt tay 5 bước `M1–M5`, `ML-KEM-768`, `ML-DSA-65`, giao diện kho khóa `ETSI GS QKD 014`, bộ kết hợp `Dual-PRF` HMAC-SHA256 + XOR và lịch khóa `HKDF-Expand` theo RFC 5869).

- **Nhóm sinh viên thực hiện:**
  - Khuất Đại Dương — `20233354`
  - Đỗ Hoàng Phúc — `20224097`
  - Phan Anh Đức — `20233336`
- **Ngành:** Kỹ thuật Điện tử – Viễn thông, Đại học Bách khoa Hà Nội
- **Giảng viên hướng dẫn:** TS. Hà Duyên Trung

## Thành phần mã nguồn

- `hybrid_pqc_qkd_sim.py` — Mã nguồn chương trình mô phỏng HQK-v1 (Python chuẩn, không cần cài thư viện ngoài cho chế độ `mock`).
- `benchmark_results.json` — Tệp kết quả kiểm thử và đo 100 lượt bắt tay đã trích dẫn trong báo cáo.

## Hướng dẫn chạy nhanh

Yêu cầu: **Python 3.11+**

```powershell
# 1. Chạy 1 phiên bắt tay thành công (M1-M5)
python hybrid_pqc_qkd_sim.py --backend mock --demo handshake

# 2. Chạy 4 kịch bản sự cố và hủy khóa (fail-closed / BURNED)
python hybrid_pqc_qkd_sim.py --backend mock --demo faults

# 3. Chạy bộ 7 bài kiểm thử tự động (gồm vector chuẩn RFC 5869)
python hybrid_pqc_qkd_sim.py --backend mock --tests-only

# 4. Xem lại số liệu đo đã lưu trong báo cáo
python hybrid_pqc_qkd_sim.py --view-results benchmark_results.json

# 5. Chạy đo hiệu năng mới (5 lượt khởi động + 100 lượt đo)
python hybrid_pqc_qkd_sim.py --backend mock --iterations 100 --warmup 5
```

> **Lưu ý:** Chế độ `MockCryptoEngine` (`--backend mock`) mô phỏng đúng kích thước byte theo FIPS 203/204 để kiểm thử khung giao thức và xử lý lỗi, không dùng để bảo mật dữ liệu thật. Chế độ `--backend oqs` sử dụng lớp `OQSEngine` khi máy đã cài sẵn thư viện C gốc `liboqs` và wrapper Python tương thích.
