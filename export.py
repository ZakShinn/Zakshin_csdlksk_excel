#!/usr/bin/env python3
"""Export all detailed checkup records from the CSDL KSK /click source.

Credentials are requested interactively and are never written to disk. Successful
check_up_id values and their exported rows are checkpointed in SQLite so a later
run can retry only unfinished records.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sqlite3
import sys
import time
from pathlib import Path
import unicodedata
from typing import Any
from urllib.parse import quote

try:
    import requests
except ImportError:
    print("Thiếu thư viện requests. Cài bằng: py -m pip install -r requirements.txt")
    raise SystemExit(2)


BASE_URL = "https://admin.csdlksk.vn"
LOGIN_URL = f"{BASE_URL}/api/auth/login"
REFRESH_URL = f"{BASE_URL}/api/auth/user/v1/refresh-token"
LIST_URL = f"{BASE_URL}/api/checkup/health-examinations/click"
DETAIL_BASE_URL = f"{BASE_URL}/api/checkup/health-examinations"

EXPORT_COLUMNS = [
    ("patient_id", "Patient ID"),
    ("check_up_id", "Check Up ID"),
    ("ngay_kham", "Ngày khám"),
    ("status", "Trạng thái"),
    ("type", "Loại"),
    ("times", "Lần khám"),
    ("full_name", "Họ và tên"),
    ("id_number", "CCCD"),
    ("date_of_birth", "Ngày sinh"),
    ("gender", "Giới tính"),
    ("detail_address", "Địa chỉ"),
    ("ma_loai_kcb", "Mã loại KCB"),
    ("facility_name", "Cơ sở"),
    ("ma_csgd", "Mã CSGD"),
    ("ten_csgd", "Tên CSGD"),
    ("ma_csktsk", "Mã CSKTSK"),
    ("_nguon", "Nguồn"),
]

ALIASES = {
    "full_name": ["ho_ten", "ho_va_ten", "ten_bn", "patient_name"],
    "id_number": ["citizen_id", "citizen_id_number", "cccd", "so_cccd", "personal_id", "so_dinh_danh", "so_dinh_danh_ca_nhan"],
    "date_of_birth": ["birthday", "birth_date", "dob", "ngay_sinh"],
    "gender": ["sex"],
    "detail_address": ["address", "dia_chi", "dia_chi_thuong_tru", "permanent_address", "residential_address"],
    "facility_name": ["ten_co_so", "ten_csyt", "co_so", "csyt_name"],
    "ma_csgd": ["facility_code", "ma_csyt", "code_csgd"],
    "ten_csgd": ["csgd_name", "facility_full_name"],
    "ma_csktsk": ["health_facility_code", "ma_csk"],
}


class APIError(RuntimeError):
    def __init__(self, message: str, status_code: int | None = None, auth_expired: bool = False):
        super().__init__(message)
        self.status_code = status_code
        self.auth_expired = auth_expired


def normalize_key(value: str) -> str:
    text = unicodedata.normalize("NFKD", value)
    text = "".join(char for char in text if not unicodedata.combining(char))
    text = text.replace("đ", "d").replace("Đ", "D").lower()
    return "".join(char for char in text if char.isalnum())


def flatten_record(value: Any, prefix: str = "", output: dict[str, Any] | None = None) -> dict[str, Any]:
    if output is None:
        output = {}
    if isinstance(value, dict):
        for key, child in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            flatten_record(child, path, output)
    elif isinstance(value, list):
        for index, child in enumerate(value, start=1):
            path = f"{prefix}[{index}]"
            flatten_record(child, path, output)
    elif prefix:
        output[prefix] = value
    return output


def leaf_name(path: str) -> str:
    return path.rsplit(".", 1)[-1].split("[", 1)[0]


def pick_value(flat: dict[str, Any], key: str) -> Any:
    names = [key, *ALIASES.get(key, [])]
    accepted = {normalize_key(name) for name in names}

    if key in flat and flat[key] not in (None, ""):
        return flat[key]

    for path, value in flat.items():
        if normalize_key(leaf_name(path)) in accepted and value not in (None, ""):
            return value
    return ""


def response_data(body: Any) -> Any:
    if isinstance(body, dict) and "data" in body:
        return body["data"]
    return body


def parse_json_response(response: requests.Response) -> Any:
    try:
        body = response.json()
    except ValueError as exc:
        raise APIError(f"Response không phải JSON (HTTP {response.status_code}).", response.status_code) from exc

    header = body.get("header") if isinstance(body, dict) else None
    if isinstance(header, dict) and header.get("success") is False:
        code = header.get("res_code") or ""
        message = header.get("res_msg") or "API báo lỗi"
        error_text = f"{code} {message}".strip()
        raise APIError(error_text, response.status_code, is_auth_error(error_text, response.status_code))
    return body


def is_auth_error(message: str, status_code: int | None = None) -> bool:
    if status_code == 401:
        return True
    text = normalize_key(message)
    return any(term in text for term in (
        "unauthorized", "tokenexpired", "expiredtoken", "invalidtoken",
        "sessionexpired", "invalidsession", "unauthenticated", "jwt",
        "phienhethan", "phiendangnhaphethan", "tokenhethan",
    ))


def safe_error_summary(response: requests.Response) -> str:
    """Return API error code/message without dumping response data or tokens."""
    try:
        body = response.json()
    except ValueError:
        return ""
    header = body.get("header") if isinstance(body, dict) else None
    error = body.get("error") if isinstance(body, dict) else None
    code = (header.get("res_code") if isinstance(header, dict) else None) or (error.get("code") if isinstance(error, dict) else None)
    message = (header.get("res_msg") if isinstance(header, dict) else None) or (error.get("message") if isinstance(error, dict) else None)
    return " ".join(part for part in (str(code or "").strip(), str(message or "").strip()) if part)


class Exporter:
    def __init__(self, db: sqlite3.Connection, max_retries: int):
        self.db = db
        self.max_retries = max_retries
        self.session = requests.Session()
        self.session.headers.update({"Accept": "application/json", "User-Agent": "CSDL-KSK-click-export/1.0"})
        self.refresh_token: str | None = None
        self.username: str | None = None
        self.password: str | None = None
        self.insecure_tls_enabled = False

    @staticmethod
    def _is_certificate_verification_error(exc: Exception) -> bool:
        message = str(exc).lower()
        return "certificate_verify_failed" in message or "certificate verify failed" in message

    def _confirm_insecure_tls(self, exc: Exception) -> None:
        if not self._is_certificate_verification_error(exc):
            raise APIError(f"Lỗi kết nối TLS: {exc}") from exc
        if self.insecure_tls_enabled:
            return

        print("\nCẢNH BÁO: Chứng chỉ HTTPS không được xác minh (có thể đã hết hạn hoặc không hợp lệ).")
        print("Nếu bỏ qua, thông tin đăng nhập và dữ liệu có thể bị chặn hoặc giả mạo trên đường truyền.")
        confirmation = input("Chỉ tiếp tục nếu bạn chấp nhận rủi ro. Nhập BO QUA để thử lại không xác minh chứng chỉ: ").strip().upper()
        if confirmation != "BO QUA":
            raise APIError("Đã hủy kết nối vì chứng chỉ HTTPS không hợp lệ.") from exc

        self.session.verify = False
        self.insecure_tls_enabled = True
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except ImportError:
            pass
        print("Đã xác nhận bỏ qua xác minh chứng chỉ cho phiên chạy này.")

    def login(self, username: str, password: str) -> None:
        self.username, self.password = username, password
        try:
            response = self.session.post(
                LOGIN_URL,
                json={"username": username, "password": password},
                timeout=(15, 60),
            )
        except requests.exceptions.SSLError as exc:
            self._confirm_insecure_tls(exc)
            try:
                response = self.session.post(
                    LOGIN_URL,
                    json={"username": username, "password": password},
                    timeout=(15, 60),
                )
            except requests.RequestException as retry_exc:
                raise APIError(f"Không kết nối được API đăng nhập: {retry_exc}") from retry_exc
        except requests.RequestException as exc:
            raise APIError(f"Không kết nối được API đăng nhập: {exc}") from exc

        if not response.ok:
            raise APIError(f"Đăng nhập thất bại (HTTP {response.status_code}). Kiểm tra tài khoản/mật khẩu hoặc trạng thái tài khoản.", response.status_code)

        body = parse_json_response(response)
        data = response_data(body)
        token = data.get("refresh_token") if isinstance(data, dict) else None
        if not token:
            raise APIError("Đăng nhập không trả về refresh_token. Tài khoản có thể cần xử lý thêm trên trang web.")

        self.refresh_token = str(token)
        print("Đăng nhập thành công.")

    def _refresh_access_session(self) -> None:
        if not self.refresh_token:
            raise APIError("Không có refresh token; cần đăng nhập lại.")
        try:
            response = self.session.post(
                REFRESH_URL,
                json={"refresh_token": self.refresh_token},
                timeout=(15, 60),
            )
        except requests.RequestException as exc:
            raise APIError(f"Không làm mới được phiên đăng nhập: {exc}") from exc
        if not response.ok:
            summary = safe_error_summary(response)
            reason = f" API: {summary}." if summary else ""
            raise APIError(f"Phiên đăng nhập không làm mới được (HTTP {response.status_code}).{reason} Hãy đăng nhập lại.", response.status_code)
        body = parse_json_response(response)
        data = response_data(body)
        rotated_token = data.get("refresh_token") if isinstance(data, dict) else None
        if rotated_token:
            self.refresh_token = str(rotated_token)

    def _recover_session(self) -> None:
        try:
            self._refresh_access_session()
            print("Đã làm mới phiên đăng nhập.")
            return
        except APIError as refresh_error:
            if not self.username or not self.password:
                raise refresh_error
            print("Refresh token hết hạn; đang đăng nhập lại để tiếp tục...")
            self.login(self.username, self.password)

    def get_json(self, url: str, *, params: dict[str, Any] | None = None, headers: dict[str, str] | None = None) -> tuple[Any, requests.Response]:
        refreshed = False
        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                response = self.session.get(url, params=params, headers=headers, timeout=(15, 120))
                if response.status_code == 401 and not refreshed:
                    self._recover_session()
                    refreshed = True
                    continue
                if response.status_code == 429 or response.status_code >= 500:
                    raise APIError(f"HTTP {response.status_code}", response.status_code)
                if not response.ok:
                    detail = "Phiên hết hạn hoặc không đủ quyền." if response.status_code == 401 else "Kiểm tra API hoặc quyền truy cập."
                    raise APIError(f"HTTP {response.status_code}. {detail}", response.status_code)
                try:
                    body = parse_json_response(response)
                except APIError as exc:
                    if exc.auth_expired and not refreshed:
                        self._recover_session()
                        refreshed = True
                        continue
                    raise
                return body, response
            except requests.exceptions.SSLError as exc:
                if self.insecure_tls_enabled or not self._is_certificate_verification_error(exc):
                    raise APIError(f"Lỗi kết nối TLS: {exc}") from exc
                self._confirm_insecure_tls(exc)
                continue
            except (requests.RequestException, APIError) as exc:
                last_error = exc
                status = getattr(exc, "status_code", None)
                if status not in (None, 429) and status < 500:
                    raise
                if attempt >= self.max_retries:
                    break
                retry_after = 0
                if isinstance(exc, APIError) and status == 429:
                    retry_after = 0
                delay = retry_after or min(60, 2 ** attempt)
                print(f"  Request lỗi ({exc}); thử lại sau {delay} giây ({attempt + 1}/{self.max_retries}).")
                time.sleep(delay)
        raise APIError(f"Hết số lần thử request: {last_error}", getattr(last_error, "status_code", None))

    def list_all_ids(self, page_size: int, rescan: bool = False) -> None:
        if rescan:
            self.set_meta("list_next_page", "1")
            self.set_meta("list_token", "")
            self.set_meta("list_complete", "0")

        if self.get_meta("list_complete") == "1":
            return

        page = int(self.get_meta("list_next_page") or "1")
        token = self.get_meta("list_token") or ""
        restarted_listing = False
        print(f"Đang lấy danh sách ID từ trang {page}...")

        while True:
            request_headers = {"x-request-token": token} if token else None
            try:
                body, response = self.get_json(
                    LIST_URL,
                    params={"page_number": page, "page_size": page_size},
                    headers=request_headers,
                )
            except APIError as exc:
                # Continuation token có thể hết hạn giữa các lần chạy. Quét lại từ trang 1;
                # check_up_id và các bản ghi đã hoàn tất vẫn được giữ trong SQLite.
                if page > 1 and exc.status_code == 400 and not restarted_listing:
                    print("Mã phân trang cũ không còn dùng được; quét lại danh sách từ trang 1.")
                    page, token, restarted_listing = 1, "", True
                    self.set_meta("list_next_page", "1")
                    self.set_meta("list_token", "")
                    continue
                raise

            payload = response_data(body)
            if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
                raise APIError(f"Cấu trúc danh sách API không đúng ở trang {page}.")

            rows = payload["data"]
            if not rows:
                self.set_meta("list_complete", "1")
                break

            self.db.executemany(
                "INSERT INTO ids(check_up_id, list_json, status) VALUES (?, ?, 'pending') "
                "ON CONFLICT(check_up_id) DO UPDATE SET list_json=excluded.list_json",
                self._list_id_rows(rows),
            )

            total_pages = int(payload.get("total_pages") or page)
            next_token = response.headers.get("x-next-request-token", "")
            next_page = page + 1
            self.set_meta("list_next_page", str(next_page))
            self.set_meta("list_token", next_token)
            self.db.commit()
            if page == 1 or page % 25 == 0 or page >= total_pages:
                print(f"  Đã ghi nhận trang {page}/{total_pages}; tổng ID trong checkpoint: {self.count_ids()}.")

            if page >= total_pages:
                self.set_meta("list_complete", "1")
                break
            page, token = next_page, next_token

        self.db.commit()
        print(f"Hoàn tất danh sách: {self.count_ids()} mã Check Up ID.")

    @staticmethod
    def _list_id_rows(rows: list[Any]) -> list[tuple[str, str]]:
        stored: list[tuple[str, str]] = []
        for row in rows:
            if not isinstance(row, dict) or row.get("check_up_id") in (None, ""):
                continue
            stored.append((str(row["check_up_id"]), json.dumps(row, ensure_ascii=False)))
        return stored

    def get_meta(self, key: str) -> str | None:
        row = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def set_meta(self, key: str, value: str) -> None:
        self.db.execute("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
        self.db.commit()

    def count_ids(self) -> int:
        return int(self.db.execute("SELECT COUNT(*) FROM ids").fetchone()[0])

    def export_details(self, excel_path: Path, flush_every: int = 100) -> tuple[int, int]:
        pending = self.db.execute(
            "SELECT check_up_id, list_json FROM ids WHERE status != 'done' ORDER BY rowid"
        ).fetchall()
        print(f"Đang lấy chi tiết {len(pending)} hồ sơ chưa hoàn tất...")
        success_count = 0
        failure_count = 0

        for index, (check_up_id, list_json) in enumerate(pending, start=1):
            print(f"Đang lấy chi tiết {index}/{len(pending)}: Check Up ID {check_up_id}", flush=True)
            try:
                detail_url = f"{DETAIL_BASE_URL}/{quote(str(check_up_id), safe='')}/click"
                body, _ = self.get_json(detail_url)
                detail = response_data(body)
                if isinstance(detail, dict) and isinstance(detail.get("data"), dict):
                    detail = detail["data"]
                if not isinstance(detail, dict):
                    raise APIError("Response chi tiết không đúng cấu trúc.")

                detail_flat = flatten_record(detail)
                list_flat = flatten_record(json.loads(list_json))
                row: dict[str, Any] = {}
                for key, _label in EXPORT_COLUMNS:
                    if key == "_nguon":
                        row[key] = "Liên thông"
                        continue
                    value = pick_value(detail_flat, key)
                    if value == "":
                        value = pick_value(list_flat, key)
                    row[key] = value
                if row["check_up_id"] == "":
                    row["check_up_id"] = str(check_up_id)
                if row["gender"] == "male":
                    row["gender"] = "Nam"
                elif row["gender"] == "female":
                    row["gender"] = "Nữ"

                serialized = json.dumps(row, ensure_ascii=False)
                raw_json = json.dumps({"detail_response": body, "list_record": json.loads(list_json)}, ensure_ascii=False)
                self.db.execute(
                    "INSERT OR REPLACE INTO records(check_up_id, row_json, raw_json) VALUES (?, ?, ?)",
                    (str(check_up_id), serialized, raw_json),
                )
                self.db.execute("UPDATE ids SET status='done', attempts=attempts+1, last_error=NULL WHERE check_up_id=?", (str(check_up_id),))
                self.db.commit()
                success_count += 1
            except Exception as exc:
                self.db.execute("UPDATE ids SET attempts=attempts+1, last_error=? WHERE check_up_id=?", (str(exc)[:1000], str(check_up_id)))
                self.db.commit()
                failure_count += 1
                print(f"  Lỗi hồ sơ {check_up_id}: {exc}. Đã lưu để thử lại lần sau.")

            if index % 25 == 0 or index == len(pending):
                done = self.db.execute("SELECT COUNT(*) FROM ids WHERE status='done'").fetchone()[0]
                print(f"  Tiến độ: {done}/{self.count_ids()} hoàn tất; lần chạy này lỗi {failure_count}.")
            if success_count and success_count % flush_every == 0:
                write_excel(self.db, excel_path)

        write_excel(self.db, excel_path)
        return success_count, failure_count


def initialize_db(path: Path) -> sqlite3.Connection:
    db = sqlite3.connect(path)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("""CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS ids (
        check_up_id TEXT PRIMARY KEY,
        list_json TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        attempts INTEGER NOT NULL DEFAULT 0,
        last_error TEXT
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS records (
        check_up_id TEXT PRIMARY KEY,
        row_json TEXT NOT NULL,
        raw_json TEXT
    )""")
    record_columns = {row[1] for row in db.execute("PRAGMA table_info(records)")}
    if "raw_json" not in record_columns:
        db.execute("ALTER TABLE records ADD COLUMN raw_json TEXT")
        # Previous checkpoints stored only the fixed export columns. Refetch them
        # once so the new workbook can contain the complete API response.
        db.execute(
            "UPDATE ids SET status='pending' WHERE status='done' AND check_up_id IN "
            "(SELECT check_up_id FROM records WHERE raw_json IS NULL)"
        )
    db.commit()
    return db


def flatten_all_fields(value: Any, prefix: str = "", output: dict[str, Any] | None = None) -> dict[str, Any]:
    if output is None:
        output = {}
    if isinstance(value, dict):
        if not value:
            output[prefix] = "{}"
        for key, child in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            flatten_all_fields(child, path, output)
    elif isinstance(value, list):
        if not value:
            output[prefix] = "[]"
        for index, child in enumerate(value, start=1):
            flatten_all_fields(child, f"{prefix}[{index}]", output)
    else:
        value_key = prefix.rsplit(".", 1)[-1].lower()
        if isinstance(value, (int, float)) and not isinstance(value, bool) and (
            value_key == "id" or value_key.endswith("_id") or value_key.startswith("ma_") or value_key.endswith("_code")
        ):
            value = str(value)
        if isinstance(value, str) and len(value) > 30_000:
            for part_index, start in enumerate(range(0, len(value), 30_000), start=1):
                output[f"{prefix} [phần {part_index}]" if prefix else f"[phần {part_index}]"] = value[start:start + 30_000]
        else:
            output[prefix] = value
    return output


def write_excel(db: sqlite3.Connection, path: Path) -> None:
    try:
        from openpyxl import Workbook
        from openpyxl.cell import WriteOnlyCell
        from openpyxl.styles import Alignment, Font, PatternFill
        from openpyxl.utils import get_column_letter
    except ImportError as exc:
        raise APIError("Thiếu thư viện openpyxl. Cài bằng: py -m pip install -r requirements.txt") from exc

    temp_path = path.with_suffix(path.suffix + ".tmp")
    fields: set[str] = set()
    for (check_up_id, raw_json) in db.execute(
        "SELECT check_up_id, raw_json FROM records WHERE raw_json IS NOT NULL ORDER BY rowid"
    ):
        source = json.loads(raw_json)
        flattened = flatten_all_fields(source)
        flattened.setdefault("check_up_id", check_up_id)
        fields.update(flattened)

    headers = ["STT", *sorted(fields)]
    if len(headers) > 16_384:
        raise APIError(f"Có {len(headers):,} cột dữ liệu, vượt giới hạn 16,384 cột của Excel.")

    workbook = Workbook(write_only=True)
    sheet = workbook.create_sheet("Dữ liệu đầy đủ")
    header_cells = []
    for label in headers:
        cell = WriteOnlyCell(sheet, value=label)
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="17365D")
        cell.alignment = Alignment(wrap_text=True, vertical="center")
        header_cells.append(cell)
    sheet.append(header_cells)
    sheet.freeze_panes = "A2"
    record_count = int(db.execute("SELECT COUNT(*) FROM records WHERE raw_json IS NOT NULL").fetchone()[0])
    sheet.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{record_count + 1}"
    sheet.column_dimensions["A"].width = 8
    for index in range(2, len(headers) + 1):
        column = get_column_letter(index)
        sheet.column_dimensions[column].width = min(32, max(14, len(str(headers[index - 1])) + 2))

    for index, (check_up_id, raw_json) in enumerate(db.execute(
        "SELECT check_up_id, raw_json FROM records WHERE raw_json IS NOT NULL ORDER BY rowid"
    ), start=1):
        source = json.loads(raw_json)
        flattened = flatten_all_fields(source)
        flattened.setdefault("check_up_id", check_up_id)
        row = [index]
        for key in headers[1:]:
            value = flattened.get(key)
            row.append(value)
        sheet.append(row)

    workbook.save(temp_path)
    os.replace(temp_path, path)


def main() -> int:
    parser = argparse.ArgumentParser(description="Xuất toàn bộ dữ liệu chi tiết từ nguồn Liên thông (/click).")
    parser.add_argument("--output", default="click_health_checkup.xlsx", help="File Excel đầu ra (mặc định: click_health_checkup.xlsx)")
    parser.add_argument("--state-db", default="click_export_state.sqlite3", help="SQLite checkpoint (mặc định: click_export_state.sqlite3)")
    parser.add_argument("--page-size", type=int, default=100, help="Số hồ sơ mỗi trang danh sách (mặc định: 100)")
    parser.add_argument("--retries", type=int, default=5, help="Số lần thử lại request bị lỗi (mặc định: 5)")
    parser.add_argument("--rescan-list", action="store_true", help="Quét lại danh sách từ trang đầu, giữ nguyên hồ sơ đã xuất")
    args = parser.parse_args()

    if args.page_size < 1 or args.retries < 0:
        parser.error("--page-size phải lớn hơn 0 và --retries không được âm.")

    username = input("Tài khoản: ").strip()
    password = getpass.getpass("Mật khẩu: ")
    if not username or not password:
        print("Cần nhập cả tài khoản và mật khẩu.", file=sys.stderr)
        return 2

    excel_path = Path(args.output).expanduser().resolve()
    db_path = Path(args.state_db).expanduser().resolve()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    excel_path.parent.mkdir(parents=True, exist_ok=True)

    print(f"Checkpoint: {db_path}")
    print(f"File xuất:   {excel_path}")
    print("Checkpoint và Excel chứa dữ liệu sức khỏe; lưu ở nơi an toàn.")

    db = initialize_db(db_path)
    exporter = Exporter(db, args.retries)
    try:
        exporter.login(username, password)
        exporter.list_all_ids(args.page_size, args.rescan_list)
        success, failures = exporter.export_details(excel_path)
    except KeyboardInterrupt:
        write_excel(db, excel_path)
        print("Đã dừng. Checkpoint được giữ lại; chạy lại lệnh để tiếp tục.", file=sys.stderr)
        return 130
    except Exception as exc:
        write_excel(db, excel_path)
        print(f"Xuất bị dừng: {exc}", file=sys.stderr)
        print("Checkpoint đã lưu. Chạy lại cùng lệnh để tiếp tục.", file=sys.stderr)
        return 1
    finally:
        db.close()

    # Reopen after close only when a summary is needed; no checkpoint is removed.
    with sqlite3.connect(db_path) as summary_db:
        remaining = int(summary_db.execute("SELECT COUNT(*) FROM ids WHERE status != 'done'").fetchone()[0])
        total = int(summary_db.execute("SELECT COUNT(*) FROM ids").fetchone()[0])
    print(f"Xong lượt này: {success} thành công, {failures} lỗi; tổng {total}, còn {remaining} cần thử lại.")
    print(f"Excel hiện có {total - remaining} hồ sơ: {excel_path}")
    if remaining:
        print("Chạy lại cùng lệnh để thử tiếp các ID chưa hoàn tất.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
