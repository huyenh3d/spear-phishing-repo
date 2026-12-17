# Domain & URL Risk Analyzer — v1

> Nâng cấp V2 theo từng bước, mã đánh giá và giới hạn dữ liệu: xem [V2_GUIDE.md](./V2_GUIDE.md).
> Danh sách domain bảo vệ hiện là tập ứng viên; cần lưu bằng chứng nguồn chính thức
> và ngày xác minh cho từng mục trước khi dùng làm chuẩn nghiên cứu. Các fixture
> trong `tests/` không phải tập đánh giá thực tế độc lập.
Module Python độc lập để hỗ trợ phòng thủ: kiểm tra chuỗi URL/tên miền **đã có** và trả về các dấu hiệu cần xem xét. Không dùng BamiBERT, không cần GPU, không truy cập URL, không thực hiện DNS/WHOIS, không sinh tên miền hoặc đăng ký tên miền.

## 1. Cách chạy

Giải nén zip, mở terminal ở thư mục chứa `analyzer.py`. Cần Python 3.10+.

```bash
python -m pip install -r requirements.txt
python analyzer.py --url https://modern.test/account
python analyzer.py --csv demo.csv --output my_results.jsonl
python -m unittest discover -s tests -v
```

Mặc định, CLI tải `data/protected_domains.json` và bốn nguồn offline trong `data/`. Có thể thay danh sách tham chiếu bằng `--references` và thư mục dữ liệu bằng `--data-dir`. `modern.test` và các tên miền khác trong dữ liệu mẫu sử dụng hậu tố dành riêng hoặc example.com để kiểm thử offline. Không có URL nào được truy cập.

PyICU và ICU hệ thống là tùy chọn; nếu không có, mã dùng skeleton Unicode portable và vẫn duy trì các ca homograph cơ bản. `tldextract` cung cấp snapshot PSL offline, `idna` là phụ thuộc bắt buộc, RapidFuzz có thể thay bằng thuật toán OSA viết bằng Python nếu chưa cài. Backend đang sử dụng được in ra stderr để theo dõi tính tái lập.

## 2. Xây dựng theo từng bước

| Bước | Thành phần | Ý nghĩa |
|---|---|---|
| 1 | `references.json` | Danh sách tổ chức và tên miền đăng ký được xác minh thủ công, làm điểm đối chiếu. Bản phát hành chỉ có dữ liệu demo, không phải danh sách thương hiệu thật. |
| 2 | `urlsplit`, IDNA, Public Suffix List (PSL) | Tách host, thư mục con/subdomain, tên miền đăng ký và suffix. Dùng PSL offline có tính đến private suffix; không đoán bừa ranh giới nếu suffix không được nhận biết. |
| 3 | ICU Unicode Skeleton | Đối chiếu hình dạng giữa label nhận được và label tham chiếu. Bao quát nhiều dạng ký tự Unicode và nhóm ASCII tương đồng. |
| 4 | Kiểm tra script | Nhận diện trộn Latin, Greek và Cyrillic trong cùng label. Đây là luật chẩn đoán giới hạn 3 nhóm chữ, không phải Unicode restriction check đầy đủ. |
| 5 | RapidFuzz OSA hoặc Python OSA | Phát hiện khoảng cách sửa chuỗi nhỏ, kể cả đảo vị trí kề nhau. |
| 6 | Quy tắc cấu trúc | Kiểm tra brand combination ở biên label, khác suffix, domain tham chiếu nằm trong subdomain, userinfo, IP literal, port và độ dài URL. |
| 7 | Hash Set/Hash Map offline | Tra cứu URL chính xác, domain chính xác và rank Tranco; giữ riêng URL/domain và metadata nguồn/thời điểm cập nhật. |
| 8 | Tổng hợp bằng chứng | Trả mức `High Risk`, `Suspicious` hoặc `No Signal` cùng danh sách dấu hiệu. |

## 3. Dữ liệu tham chiếu

Sửa `data/protected_domains.json` để thêm **chỉ các tên miền đăng ký đã được tổ chức/cơ quan xác minh**, theo các trường `organization` và `domain`. Có thể thêm nhiều tên miền chính thức của cùng tổ chức; mỗi tên miền cần một dòng. Không thêm URL path hoặc địa chỉ email. Tên miền tham chiếu phải là registrable domain, không phải subdomain.

Bản `data/protected_domains.json` hiện bao gồm các domain chính thức đã xác minh ở nhóm công nghệ, ngân hàng Việt Nam, thương mại điện tử, mạng xã hội, ví điện tử, cơ quan nhà nước và vận chuyển. Không sử dụng danh sách demo `references.json` làm công cụ đánh giá production. Các tổ chức có nhiều tên miền cần khai báo đầy đủ để tránh nhận nhầm tên miền của họ thành tên miền giả. Đặt danh sách dữ liệu tham chiếu và phiên bản PSL/ICU cố định trong cùng một thực nghiệm.

## 4. Đầu vào và đầu ra

Nhận một URL HTTP(S) hoặc hostname trần. CSV chỉ cần cột `url`; JSONL xuất mỗi hàng đã kiểm tra kèm số dòng. Không lưu URL gốc, path, query hoặc credentials vào kết quả, nhằm giảm nguy cơ ghi log thông tin nhạy cảm. Hostname và domain vẫn có thể là dữ liệu nhạy cảm; giữ kết quả trong phạm vi được phép.

Trạng thái:
- `review_required`: có ít nhất một tín hiệu cần kiểm tra.
- `no_review_signal_detected`: không có tín hiệu cảnh báo của luật hiện tại, **không đồng nghĩa an toàn**.
- `invalid_input`: không phân tích được hoặc không hỗ trợ định dạng.

Mức nguy cơ:
- `High Risk`: URL chính xác hoặc registrable domain trùng blacklist offline.
- `Suspicious`: có dấu hiệu gần đúng/giả mạo hoặc cấu trúc bất thường cần xác minh.
- `No Signal`: chưa có tín hiệu của luật hiện tại, không đồng nghĩa an toàn.

Dấu hiệu có cấp `high`, `review` hoặc `info`; thông tin IDN/Punycode, HTTP, URL dài không tự động làm URL thành độc hại. `reference_match` chỉ xác nhận tên miền đăng ký nằm trong danh sách tham chiếu, không xác minh trang web an toàn.

## 5. Đã kiểm thử

Chạy 26 unit tests bằng Python 3.12, `idna`, tldextract và OSA Python. Test cố định, không gửi yêu cầu mạng. `tests/calibration_cases.json` là tập hiệu chỉnh, `tests/evaluation_cases.json` là tập đánh giá cuối độc lập. Hai tập bao phủ URL hợp lệ đã xác minh, phishing đã xác minh, homograph, typosquatting, giả mạo domain và URL hợp lệ có cấu trúc bất thường. Xem `test_results.txt` và `demo_results.jsonl`. Kết quả này chỉ chứng minh các chức năng hoạt động đúng trên ca kiểm thử đã định nghĩa, **không phải accuracy, recall hay F1 của hệ thống thực tế**.

## 6. Giới hạn v1 và hướng tiếp theo

- Thực nghiệm tiếp theo cần tập tên miền đáng tin cậy và tên miền đáng ngờ do chuyên gia xác minh; kiểm thử độc lập, tránh lặp nội dung và trùng mẫu tham chiếu/nguồn.
- Luật khoảng cách sửa chuỗi và so khớp thương hiệu là heuristic; có thể bỏ sót và báo nhầm. Kiểm tra danh sách domain chính thức, trường hợp có nhiều TLD hợp lệ, IDN hợp pháp và từ phổ biến.
- Không bảo đảm phát hiện mọi cách giả mạo (đặc biệt là tổ hợp nằm giữa label, các Unicode ngoài nhóm kiểm tra trộn script, URL rút gọn, nội dung trang và chuyển hướng). Không phải trình phân loại phishing hoàn chỉnh.
- Không kiểm tra thời gian đăng ký, reputation hoặc đích cuối của redirect; bản này chỉ phân tích chuỗi offline.
- Nguồn blacklist là snapshot offline; thời điểm cập nhật lấy từ metadata bản ghi hoặc mtime file. Cần cập nhật dữ liệu theo lịch riêng trước khi dùng production.
- Không dùng kết quả v1 để tự động chặn tên miền nếu chưa kiểm định mức báo nhầm. Cần chọn ngưỡng bằng tập validation rồi đo Precision, Recall, F1 và thời gian trên test độc lập.

## 7. Tài liệu kỹ thuật

- Unicode UTS #39: https://www.unicode.org/reports/tr39/
- ICU SpoofChecker: https://unicode-org.github.io/icu-docs/apidoc/released/icu4c/uspoof_8h.html
- Public Suffix List: https://publicsuffix.org/
- tldextract: https://github.com/john-kurkowski/tldextract
- RapidFuzz: https://github.com/rapidfuzz/RapidFuzz
- IDNA Python: https://github.com/kjd/idna

Đây là một module phân tích offline nguyên bản, không sao chép nguyên mã của Chromium, PhishHunter hay PhishGuard.
