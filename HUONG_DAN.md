# Thử nghiệm tấn công trên hệ mã hóa CP-ABE

Bản chạy thử dựng theo bài báo:
P. T. Le, H. Q. Le, V. C. Trinh, *"Several Attacks on Attribute-based Encryption Schemes"*,
Comput. Mater. Contin., 2025.

Gồm hai phần, mỗi phần một file chạy riêng:
- **Mục 3 — tấn công cấu kết thuộc tính** (collusion), hệ mã hóa ECC → `chay_ABE.bat`
- **Mục 4 — tấn công anonymous key-leakage** (AKL), hệ mã hóa pairing → `chay_AKL.bat`

```
ABE-Attacks\
  chay_ABE.bat        chay Muc 3 (collusion)
  chay_AKL.bat        chay Muc 4 (AKL)
  bin\ abe_attacks.exe (Muc 3), akl_attacks.exe (Muc 4)
  src\ attacks.cpp, akl.cpp, sysinfo.h, CMakeLists.txt
  ket_qua\<ngày_giờ>\ mỗi lần chạy một thư mục
```

## Chạy
- **Nhấp đúp** `chay_ABE.bat` hoặc `chay_AKL.bat` → chọn 1 → nhập số lần chạy (Enter = 1000).
- **Dòng lệnh:** `chay_ABE.bat 5000` hoặc `chay_AKL.bat 5000`
- Gọi trực tiếp: `bin\abe_attacks.exe <so_lan> <file.csv>` / `bin\akl_attacks.exe <so_lan> <file.csv>`

## Mục 3 — Tấn công cấu kết thuộc tính (`chay_ABE.bat`)
Bài báo chỉ ra: ở ba hệ mã hóa CP-ABE không dùng pairing (nền ECC), hai người dùng **cấu kết** có thể
chế ra khóa thuộc tính mà một người chưa từng được cấp. Chương trình dựng **KeyGen trung thực** của mỗi
hệ mã hóa, cho Bob có khóa cho thuộc tính {i, j}, Alice chỉ có {i}, rồi thực hiện tấn công để Alice có khóa
thuộc tính j. Cột **Forged==real** đếm số lần khóa giả mạo **trùng đúng** khóa mà nhà cấp quyền lẽ ra cấp
cho Alice — tức tấn công thành công (đúng phần "Correctness" bài báo chứng minh).

| Hệ mã hóa | Cấu trúc khóa thuộc tính | Tấn công |
|---|---|---|
| Ding et al. [5] | SK = k_i + H(GID)·n | X = SK_i,Bob − SK_i,Alice ; Y = SK_j,Bob − X |
| Wang et al. [6] | a_att + u = γ·r1 + β·r2 | r1_A2 = r1_B2 + r1_A1 − r1_B1 (tương tự r2) |
| Sowjanya et al. [7] | D_i = H(UID)·α·α_i⁻¹ | D2_Alice = D2_Bob · H(UID_Bob)⁻¹ · H(UID_Alice) |

Mọi phép tính trên Z_p với p là bậc của đường cong secp256r1 (OpenSSL), cùng nhóm mà các hệ mã hóa dùng.
Cột **Attack(us)** là thời gian chế một khóa thuộc tính (micro giây).

## Mục 4 — Tấn công Anonymous Key-Leakage (`chay_AKL.bat`)
Bài báo định nghĩa tấn công AKL: một người dùng hợp lệ (xấu) **tái ngẫu nhiên hóa** khóa bí mật của
mình bằng randomness mới r+r', **chỉ dùng tham số công khai** (không cần master key), thành một khóa mới
hợp lệ. Vì khóa mới có phân bố giống hệt khóa mà nhà cấp quyền cấp, bất kỳ ai trong t người có cùng tập
thuộc tính cũng có thể đã tạo ra nó → người làm lộ khóa **ẩn danh ở mức 1/t**.

Chương trình dựng Setup + Extract trung thực cho từng hệ mã hóa, cho kẻ tấn công tái ngẫu nhiên hóa khóa,
rồi so khóa giả với khóa mà nhà cấp quyền sẽ cấp với randomness r+r' (dựng từ master key). Cột
**Forged==real** đếm số lần hai khóa trùng nhau từng thành phần — tức khóa giả là khóa thật, không truy vết được.

| Hệ mã hóa | Kẻ tấn công | Tái ngẫu nhiên hóa |
|---|---|---|
| Waters PKC'11 [15] | 1 người | d0·(g^a)^r', d0'·g^r', d_i·h_i^r' |
| Riepel–Wee CCS'22 [22] | 1 người | d0·H(N+1)^r', d0'·g̃^r', d_u·H(u)^r' |
| Chen et al. [29] (k=1) | nhóm q người | K'_x = ∏ K_i,x^{t_i}, với ∑t_i = 1 |

Với trường hợp nhóm (Chen), vì ∑t_i = 1 nên số hạng master key (κ) trong K_{ℓ+1} được giữ nguyên, nên
khóa gộp vẫn đúng dạng — đúng như bài báo phân tích. Nhóm pairing BLS12-381 (RELIC). Cột **Attack(us)**
là thời gian chế một khóa.

## Kết quả (trong `ket_qua\<ngày_giờ>\`)
- `abe_attacks_results.csv` / `akl_attacks_results.csv`: mỗi hệ mã hóa một dòng, kèm cấu hình máy (CPU, xung, nhân/luồng, RAM, HĐH, trình biên dịch, thư viện).
- `*_report.txt`: báo cáo đọc được.
- `cau_hinh_may.txt`: cấu hình chi tiết lấy từ Windows.
- `tham_so.txt`: tham số lần chạy.

## Phạm vi và lưu ý
- Làm cả **Mục 3** (collusion, OpenSSL) và **Mục 4** (AKL, RELIC/BLS12-381).
- Bản AKL kiểm chứng **chính thao tác chế khóa** (là số học trên nhóm): khóa giả trùng đúng khóa hợp lệ.
  Không dựng lại toàn bộ Encrypt/Decrypt bằng pairing, vì tính đúng đắn của tấn công nằm ở việc khóa giả
  là một khóa thật — không cần giải mã để chứng minh.
- Đây là **tái lập phân tích an toàn** của chính nhóm tác giả, nhằm chứng minh các hệ mã hóa đã công bố
  dễ bị các tấn công nội bộ này — không phải công cụ tấn công hệ thống thật.

## Tự build lại
MSYS2 UCRT64:
```
pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-openssl git
# Muc 3 (OpenSSL) build ngay:
cmake -S src -B build -G "MSYS Makefiles" && cmake --build build          # -> src\bin\abe_attacks.exe
# Muc 4 (AKL) can RELIC:
git clone https://github.com/relic-toolkit/relic.git
cmake -S relic -B relic/build -G "MSYS Makefiles" -DALLOC=DYNAMIC -DFP_PRIME=381 -DARITH=easy \
      -DCHECK=off -DTESTS=0 -DBENCH=0 -DWSIZE=64 -DSHLIB=OFF -DOPSYS=WINDOWS -DSEED=WCGR \
      -DCMAKE_INSTALL_PREFIX=%USERPROFILE%\relic-inst
cmake --build relic/build && cmake --install relic/build
cmake -S src -B build2 -G "MSYS Makefiles" -DRELIC_ROOT=%USERPROFILE%\relic-inst && cmake --build build2
```
