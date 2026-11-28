#!/usr/bin/env python3
"""data/status.json(평문) 를 AES-256-GCM 암호문으로 빌드한다.

index.html 은 이 파일이 없어도 http(s) 로 열리면 data/status.enc.json 을 읽지만,
로컬 파일로 열거나 오프라인일 때도 잠금 화면이 그대로 동작하도록 암호문 사본을
index.html 안에 심어 둔다. 평문은 index.html 어디에도 남기지 않는다.

비밀번호는 소스에 넣지 않는다. 아래 순서로 찾는다.
  1) --pin 인자
  2) 환경변수 YUJIN_OFFICE_PIN
  3) data/.pin 파일 (깃에서 제외됨)

salt 는 기존 data/status.enc.json 의 값을 그대로 다시 쓴다.
그래야 '이 기기에 기억하기'로 저장해 둔 키가 다시 빌드해도 계속 열린다.
새 salt 를 쓰려면 --new-salt.

usage:
  YUJIN_OFFICE_PIN=**** python3 build.py
  python3 build.py --pin **** --new-salt
"""
import argparse
import base64
import json
import os
import pathlib
import re
import secrets
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

HERE = pathlib.Path(__file__).resolve().parent
STATUS_PLAIN = HERE / "data" / "status.json"
STATUS_ENC = HERE / "data" / "status.enc.json"
PIN_FILE = HERE / "data" / ".pin"
HTML_PATH = HERE / "index.html"

ITERATIONS = 150_000
SALT_BYTES = 16
IV_BYTES = 12
BLOCK_RE = re.compile(
    r'<script id="fallback-status-enc" type="application/json">.*?</script>',
    re.S,
)


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def resolve_pin(cli_pin: str | None) -> str:
    if cli_pin:
        return cli_pin
    env = os.environ.get("YUJIN_OFFICE_PIN")
    if env:
        return env
    if PIN_FILE.exists():
        text = PIN_FILE.read_text(encoding="utf-8").strip()
        if text:
            return text
    sys.exit(
        "비밀번호를 찾지 못했습니다. --pin, YUJIN_OFFICE_PIN 환경변수, "
        "또는 data/.pin 파일 중 하나로 넘겨 주세요."
    )


def existing_salt() -> bytes | None:
    if not STATUS_ENC.exists():
        return None
    try:
        old = json.loads(STATUS_ENC.read_text(encoding="utf-8"))
        return base64.b64decode(old["kdf"]["salt"])
    except Exception:
        return None


def collect_strings(node, out: list[str]) -> None:
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, dict):
        for v in node.values():
            collect_strings(v, out)
    elif isinstance(node, list):
        for v in node:
            collect_strings(v, out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pin", help="잠금 비밀번호 (없으면 환경변수·data/.pin)")
    ap.add_argument("--new-salt", action="store_true", help="salt 를 새로 만든다")
    args = ap.parse_args()

    pin = resolve_pin(args.pin)

    if not STATUS_PLAIN.exists():
        sys.exit(f"평문 데이터가 없습니다: {STATUS_PLAIN}")

    raw = STATUS_PLAIN.read_bytes()
    data = json.loads(raw.decode("utf-8"))

    salt = None if args.new_salt else existing_salt()
    if salt is None:
        salt = secrets.token_bytes(SALT_BYTES)

    key = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    ).derive(pin.encode("utf-8"))

    iv = secrets.token_bytes(IV_BYTES)
    plaintext = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(iv, plaintext, None)

    # 방금 만든 암호문을 실제로 다시 열어 확인한다 (키·IV·태그 검증)
    check = AESGCM(key).decrypt(iv, ciphertext, None)
    if check != plaintext:
        sys.exit("암호화 검증에 실패했습니다. 아무것도 저장하지 않았습니다.")

    envelope = {
        "v": 1,
        "alg": "AES-256-GCM",
        "kdf": {
            "name": "PBKDF2",
            "hash": "SHA-256",
            "iterations": ITERATIONS,
            "salt": b64(salt),
        },
        "iv": b64(iv),
        "ciphertext": b64(ciphertext),
    }
    enc_text = json.dumps(envelope, separators=(",", ":"))

    STATUS_ENC.write_text(enc_text + "\n", encoding="utf-8")

    html = HTML_PATH.read_text(encoding="utf-8")
    if not BLOCK_RE.search(html):
        sys.exit('index.html 에서 <script id="fallback-status-enc"> 블록을 찾지 못했습니다')
    block = '<script id="fallback-status-enc" type="application/json">' + enc_text + "</script>"
    html = BLOCK_RE.sub(lambda _m: block, html, count=1)
    HTML_PATH.write_text(html, encoding="utf-8")

    # ── 평문 누출 자체 점검 ─────────────────────────────────
    leaks = []
    if pin and pin in html:
        leaks.append("비밀번호가 index.html 에 남아 있습니다")
    if '<script id="fallback-status"' in html:
        leaks.append("옛 평문 fallback 블록이 남아 있습니다")
    strings: list[str] = []
    collect_strings(data, strings)
    for s in strings:
        # 앱 화면의 바로가기 URL 은 현황 문구가 아니라 고정 링크라 검사에서 뺀다.
        if s.startswith("http"):
            continue
        if len(s) >= 10 and s in html:
            leaks.append(f"평문 문구가 index.html 에 남아 있습니다: {s[:40]}…")
    if leaks:
        for msg in leaks:
            print("누출:", msg, file=sys.stderr)
        sys.exit("평문 누출 점검 실패 — index.html 을 확인해 주세요")

    print("data/status.enc.json 갱신 완료")
    print(f"  평문 {len(plaintext):,}자 → 암호문 {len(ciphertext):,}바이트 "
          f"(base64 {len(envelope['ciphertext']):,}자)")
    print(f"  PBKDF2-SHA256 {ITERATIONS:,}회 · salt {b64(salt)[:8]}… · IV 새로 생성")
    print(f"index.html fallback 갱신 완료 ({len(html):,}자)")
    print("평문 누출 점검 통과 · 비밀번호는 저장 파일 어디에도 남지 않았습니다")


if __name__ == "__main__":
    main()
