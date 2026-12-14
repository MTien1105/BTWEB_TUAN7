# BTWEB_TUAN7 — Spring Boot 3 & Spring Security 6 JWT (Nimbus JOSE+JWT)

Dự án thực hành bài giảng **JSON Web Token (JWT)** với Spring Boot 3 & Spring Security 6, sử dụng thư viện **Nimbus JOSE+JWT** (`com.nimbusds:nimbus-jose-jwt`) thay thế `jjwt`, và bổ sung chức năng **quản lý token trong Database** (Access Token, Refresh Token, Revoke Token, Logout).

## Công nghệ sử dụng
- Java 21, Spring Boot 3.3.5, Spring Security 6, Spring Data JPA
- Nimbus JOSE+JWT (`9.47`)
- MySQL (cấu hình mặc định) & H2 In-Memory (`h2` profile / integration test)
- Thymeleaf + Bootstrap 5 + jQuery AJAX

## Các API chính
| Method | Endpoint | Mô tả |
|---|---|---|
| `POST` | `/auth/signup` | Đăng ký tài khoản mới |
| `POST` | `/auth/login` | Đăng nhập, sinh Access Token & Refresh Token lưu vào DB (`tokens`) |
| `POST` | `/auth/refresh` | Làm mới Access Token & Refresh Token (rotation, thu hồi token cũ) |
| `POST` | `/auth/revoke` | Thu hồi 1 token cụ thể trong DB (qua body `{"token": "..."}` hoặc `Authorization: Bearer`) |
| `POST` | `/auth/logout` | Thu hồi toàn bộ token đang hoạt động của user trong DB |
| `GET` | `/users/me` | Lấy thông tin user đang đăng nhập (yêu cầu Bearer Access Token hợp lệ chưa bị revoke) |
| `GET` | `/users/` | Lấy danh sách users (yêu cầu Bearer Access Token) |
| `GET` | `/login`, `/user/profile` | Giao diện Thymeleaf + AJAX demo |

## Chạy test & ứng dụng
- Chạy integration tests (dùng H2 in-memory):
  ```bash
  mvn test
  ```
- Chạy ứng dụng với H2 (không cần cài MySQL):
  ```bash
  mvn spring-boot:run -Dspring-boot.run.profiles=h2
  ```
- Chạy ứng dụng với MySQL (cấu hình trong `application.properties`, port `8005`):
  ```bash
  mvn spring-boot:run
  ```
