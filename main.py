#!/usr/bin/env python3
"""Same-origin crawler for the Visualping password challenge."""

from __future__ import annotations

import argparse
import base64
import gzip
from html.parser import HTMLParser
import io
import os
import re
import struct
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from collections import deque

HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
DATA_ATTR = re.compile(r"""\b(data-[\w-]+)\s*=\s*(['\"])(.*?)\2""", re.S)

PASSWORD = re.compile(rb"VISUALPING\{[0-9a-fA-F]{16}\}")
PASSWORD_S = re.compile(r"VISUALPING\{[0-9a-fA-F]{16}\}")
DECOY = "VISUALPING{0000deadbeef0000}"
REPORT_PATH = "/report"
URL_ATTRS = {"action", "background", "data", "formaction", "href", "poster", "src"}
CSS_URL = re.compile(r"(?:url\(\s*|@import\s+)[\"']?([^\"')\s;]+)", re.I)
SCRIPT_URL = re.compile(
    r"[\"']((?:https?://|//|/|\./|\.\./)[^\"'<>\s]+|[^\"'<>\s]+\.(?:html?|css|js|json|xml|svg|png|jpe?g|gif|webp|pdf|txt|ico|woff2?)(?:\?[^\"'<>\s]*)?)[\"']",
    re.I,
)
BASE64_BLOB = re.compile(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/])")
NUM_ARRAY = re.compile(r"\[\s*\d+(?:\s*,\s*\d+){10,}\s*\]")
# 8x12 bitmaps sampled from the site's banner font, plus typical hex shapes.
GLYPHS = {
    "V": "110000111100001111100011011001110110011001100110011111100011111000111100001111000000000000000000",
    "I": "111111111111111100011100000111000001110000011100000111000001110011111111111111110000000000000000",
    "S": "011111101111111011100000111000001111110000111110000001111000011111111111111111100000000000000000",
    "U": "110000111110001111100011111000111110001111100011111000111110011101111111001111100000000000000000",
    "A": "000111000011110000111100001111000011011001100110011111100111111111100011110000110000000000000000",
    "L": "111000001110000011100000111000001110000011100000111000001110000011111111111111110000000000000000",
    "P": "111111001111111111100111111000111110011111111110111000001110000011100000111000000000000000000000",
    "N": "111000111110001111110011111100111101101111011011110011111100111111000111110001110000000000000000",
    "G": "001111100111111101100000111000001110000011101111111000110110001101111111001111110000000000000000",
    "{": "000011110001110000011100000111000001110011111000111110000001110000011100000111000001110000011111",
    "}": "111110000011100000011100000111000001110000011111000011110001110000011100000111000001100011111000",
    "0": "001111000111111001100111111001111111101111101011111001110110011101111110001111000000000000000000",
    "1": "011110001111110000011100000111000001110000011100000111000001110011111111111111110000000000000000",
    "2": "011111101111111100000111000001110000011000011110001110000111000011111111111111110000000000000000",
    "3": "011111001111111000000110000001100011111000111110000001110000011101111111011111100000000000000000",
    "4": "000011100001111000011110001101100110011001000110111111111111111100000110000001100000000000000000",
    "5": "111111111111111111100000111000001111110011111110000001110000011101111111011111100000000000000000",
    "6": "001111000111111011100000111000001111110011111111111001111110011101111111001111100000000000000000",
    "7": "111111111111111100000111000011100000111000011100000111000001100000111000011100000000000000000000",
    "8": "011111001111111111100111111001110111111001111110111001111110011111111111011111100000000000000000",
    "9": "001111000111111011100111111001110111111100111111000001110000011101111110001111000000000000000000",
    "a": "000000000000000001111100111111100000011001111110110001111111111101100111011111110000000000000000",
    "b": "111000001110000011100000111011001111111011100111111001111110011111111110111011000000000000000000",
    "c": "000000000000000000011110011111110111000111100000111000001111000001111111001111110000000000000000",
    "d": "000001100000011000000110011101101111111111100111111001111110011101111111011101100000000000000000",
    "e": "000000000000000000011100011111101110011111111111111111111110000001111111001111110000000000000000",
    "f": "000111110001110000011000111111110001100000011000000110000001100000011000000110000000000000000000",
}


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.base: str | None = None
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): value for key, value in attrs if value is not None}
        if tag.lower() == "base" and values.get("href"):
            self.base = values["href"]
        for key, value in values.items():
            if key in URL_ATTRS:
                self.links.append(value)
            elif key.startswith("data-") and value.startswith(("/", "./", "../", "http://", "https://")):
                self.links.append(value)
            elif key == "srcset":
                self.links.extend(part.strip().split()[0] for part in value.split(",") if part.strip())
            elif tag.lower() == "meta" and key == "content" and "url=" in value.lower():
                self.links.append(re.split(r"url=", value, maxsplit=1, flags=re.I)[1].strip(" '\""))
            elif key in {"onclick", "onload", "onsubmit", "style"}:
                self.links.extend(find_text_urls(value))


class SameOriginRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, origin: tuple[str, str, int | None]) -> None:
        self.origin = origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if origin_of(newurl) != self.origin:
            raise urllib.error.HTTPError(newurl, code, "cross-origin redirect blocked", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def origin_of(url: str) -> tuple[str, str, int | None]:
    parsed = urllib.parse.urlsplit(url)
    return parsed.scheme.lower(), (parsed.hostname or "").lower(), parsed.port


def challenge_url(url: str) -> str:
    """Unwrap Google's redirect without sending challenge credentials to Google."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.hostname and parsed.hostname.lower() in {"google.com", "www.google.com"}:
        target = urllib.parse.parse_qs(parsed.query).get("q", [None])[0]
        if target:
            return target
    return url


def find_text_urls(text: str) -> list[str]:
    return [*CSS_URL.findall(text), *(match.group(1) for match in SCRIPT_URL.finditer(text))]


def is_report(url: str) -> bool:
    path = urllib.parse.urlsplit(url).path.rstrip("/") or "/"
    return path == REPORT_PATH or path.startswith(REPORT_PATH + "/")


def decoded_payloads(data: bytes) -> list[bytes]:
    """Expose common containers and encodings while bounding expansion."""
    found: list[bytes] = [data]
    for decoder in (gzip.decompress, zlib.decompress):
        try:
            value = decoder(data)
            if len(value) <= 20_000_000:
                found.append(value)
        except (OSError, EOFError, zlib.error):
            pass
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                if info.file_size <= 20_000_000:
                    found.append(archive.read(info))
    except (zipfile.BadZipFile, RuntimeError, OSError):
        pass
    for match in list(BASE64_BLOB.finditer(data))[:1000]:
        try:
            value = base64.b64decode(match.group(), validate=True)
            if value and len(value) <= 20_000_000:
                found.append(value)
        except ValueError:
            pass
    for marker in (b"stream", b"zTXt", b"iTXt"):
        start = 0
        while (at := data.find(marker, start)) >= 0:
            window = data[at + len(marker) : at + len(marker) + 2_000_000].lstrip(b"\r\n\x00")
            for offset in range(min(128, len(window))):
                if window[offset : offset + 1] == b"x":
                    try:
                        value = zlib.decompress(window[offset:])
                        if len(value) <= 20_000_000:
                            found.append(value)
                        break
                    except zlib.error:
                        pass
            start = at + len(marker)
    return found


def js_decoded_payloads(text: str) -> list[bytes]:
    """Recover passwords hidden as char-code arrays / String.fromCharCode data."""
    found: list[bytes] = []
    for raw in NUM_ARRAY.findall(text):
        nums = [int(part) for part in re.findall(r"\d+", raw)]
        if nums and all(0 <= n <= 255 for n in nums) and len(nums) <= 10_000:
            found.append(bytes(nums))
    return found


def utf16_texts(data: bytes) -> list[str]:
    texts: list[str] = []
    for encoding in ("utf-16-le", "utf-16-be", "utf-16"):
        try:
            texts.append(data.decode(encoding))
        except UnicodeError:
            pass
    return texts


def text_versions(data: bytes) -> list[str]:
    texts: list[str] = []
    for encoding in ("utf-8", "latin-1"):
        try:
            texts.append(data.decode(encoding))
        except UnicodeError:
            pass
    texts.extend(utf16_texts(data))
    return texts


def locate_passwords(data: bytes, headers: str = "", content_type: str = "") -> dict[str, str]:
    """Map each password to the most specific place it appears in this response."""
    found: dict[str, str] = {}

    def add(values: set[str] | list[str], part: str) -> None:
        for value in values:
            if value and value not in found:
                found[value] = part

    for line in headers.splitlines():
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        hits = PASSWORD_S.findall(value)
        if hits:
            add(hits, f"HTTP header {name.strip()}")

    add(exif_passwords(data), "JPEG EXIF UserComment")
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        add(ocr_png_passwords(data), "PNG image pixels")

    utf8 = data.decode("utf-8", "replace")
    for extra in js_decoded_payloads(utf8):
        decoded = extra.decode("latin-1", "replace")
        add(PASSWORD_S.findall(decoded), "JavaScript char-code array")

    if "javascript" in content_type or utf8.lstrip().startswith(("//", "(function", "var ")):
        add(PASSWORD_S.findall(utf8), "JavaScript source")

    if "html" in content_type or "<html" in utf8[:1000].lower() or "<!doctype" in utf8[:200].lower():
        for comment in HTML_COMMENT.findall(utf8):
            add(PASSWORD_S.findall(comment), "HTML comment")
        for name, _quote, value in DATA_ATTR.findall(utf8):
            add(PASSWORD_S.findall(value), f"HTML attribute {name}")
        add(PASSWORD_S.findall(utf8), "HTML body")

    add(PASSWORD_S.findall(utf8), "response body")
    for payload in decoded_payloads(data)[1:]:
        for text in text_versions(payload):
            add(PASSWORD_S.findall(text), "decoded payload")
    for text in utf16_texts(data):
        add(PASSWORD_S.findall(text), "UTF-16 body")
    return found


def exif_passwords(data: bytes) -> set[str]:
    """Read JPEG EXIF UserComment / ImageDescription, including UNICODE UTF-16."""
    found: set[str] = set()
    if not data.startswith(b"\xff\xd8"):
        return found
    pos = 2
    while pos + 4 <= len(data) and data[pos] == 0xFF:
        marker = data[pos + 1]
        if marker == 0xDA:
            break
        seglen = struct.unpack(">H", data[pos + 2 : pos + 4])[0]
        seg = data[pos + 4 : pos + 2 + seglen]
        if marker == 0xFE:
            found.update(PASSWORD_S.findall(seg.decode("latin-1", "replace")))
            found.update(PASSWORD_S.findall(seg.decode("utf-16-le", "replace")))
        if marker == 0xE1 and seg.startswith(b"Exif\x00\x00"):
            found.update(_tiff_passwords(seg[6:]))
        pos += 2 + seglen
        if pos > len(data):
            break
    return found


def _tiff_passwords(tiff: bytes) -> set[str]:
    found: set[str] = set()
    if tiff[:2] not in {b"II", b"MM"}:
        return found
    endian = "<" if tiff[:2] == b"II" else ">"

    def u16(at: int) -> int:
        return struct.unpack(endian + "H", tiff[at : at + 2])[0]

    def u32(at: int) -> int:
        return struct.unpack(endian + "I", tiff[at : at + 4])[0]

    def walk(offset: int) -> int:
        if offset + 2 > len(tiff):
            return 0
        n = u16(offset)
        p = offset + 2
        for _ in range(n):
            if p + 12 > len(tiff):
                break
            tag, typ, count = struct.unpack(endian + "HHI", tiff[p : p + 8])
            val = tiff[p + 8 : p + 12]
            size = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1}.get(typ, 1)
            nbytes = count * size
            if nbytes <= 4:
                raw = val[:nbytes]
            else:
                off = struct.unpack(endian + "I", val)[0]
                raw = tiff[off : off + nbytes]
            if tag == 34665 and nbytes == 4:
                walk(struct.unpack(endian + "I", raw.ljust(4, b"\x00"))[0])
            else:
                found.update(_comment_passwords(raw))
            p += 12
        return u32(p) if p + 4 <= len(tiff) else 0

    try:
        nxt = walk(u32(4))
        if nxt:
            walk(nxt)
    except (struct.error, OSError):
        pass
    return found


def _comment_passwords(raw: bytes) -> set[str]:
    found = set(PASSWORD_S.findall(raw.decode("latin-1", "replace")))
    payload = raw
    if payload.startswith(b"UNICODE\x00"):
        payload = payload[8:]
    for encoding in ("utf-16-le", "utf-16-be", "utf-8", "latin-1"):
        try:
            found.update(PASSWORD_S.findall(payload.decode(encoding)))
        except UnicodeError:
            pass
    return found


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def decode_png(data: bytes) -> tuple[int, int, int, bytes] | None:
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    pos = 8
    width = height = color = None
    idat = b""
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        chunk = data[pos + 8 : pos + 8 + length]
        if ctype == b"IHDR":
            width, height, _bitd, color, _comp, _filt, _inter = struct.unpack(">IIBBBBB", chunk)
        elif ctype == b"IDAT":
            idat += chunk
        elif ctype == b"IEND":
            break
        pos += 12 + length
    if width is None or height is None or color not in {2, 6} or width * height > 4_000_000:
        return None
    try:
        raw = zlib.decompress(idat)
    except zlib.error:
        return None
    bpp = 3 if color == 2 else 4
    stride = width * bpp
    out = bytearray()
    prev = bytearray(stride)
    i = 0
    try:
        for _y in range(height):
            filt = raw[i]
            i += 1
            scan = bytearray(raw[i : i + stride])
            i += stride
            recon = bytearray(stride)
            for x, value in enumerate(scan):
                a = recon[x - bpp] if x >= bpp else 0
                b = prev[x]
                c = prev[x - bpp] if x >= bpp else 0
                if filt == 0:
                    recon[x] = value
                elif filt == 1:
                    recon[x] = (value + a) & 255
                elif filt == 2:
                    recon[x] = (value + b) & 255
                elif filt == 3:
                    recon[x] = (value + ((a + b) // 2)) & 255
                elif filt == 4:
                    recon[x] = (value + _paeth(a, b, c)) & 255
                else:
                    return None
            out.extend(recon)
            prev = recon
    except IndexError:
        return None
    return width, height, bpp, bytes(out)


def ocr_png_passwords(data: bytes) -> set[str]:
    """Read high-contrast banner images that paint the password as pixels."""
    decoded = decode_png(data)
    if decoded is None:
        return set()
    width, height, bpp, pixels = decoded
    if width < 200 or height < 30 or height > 220:
        return set()
    ink = []
    for y in range(height):
        row = []
        for x in range(width):
            i = (y * width + x) * bpp
            lum = (pixels[i] + pixels[i + 1] + pixels[i + 2]) / 3
            row.append(lum < 140)
        ink.append(row)
    ys = [y for y in range(height) if any(ink[y])]
    xs = [x for x in range(width) if any(ink[y][x] for y in range(height))]
    if not ys or not xs:
        return set()
    y0, y1, x0, x1 = ys[0], ys[-1], xs[0], xs[-1]
    col = [sum(ink[y][x] for y in range(y0, y1 + 1)) for x in range(x0, x1 + 1)]
    spans: list[tuple[int, int]] = []
    inside = False
    start = 0
    for i, value in enumerate(col):
        if value > 2 and not inside:
            start = i
            inside = True
        elif value <= 2 and inside:
            spans.append((start, i))
            inside = False
    if inside:
        spans.append((start, len(col)))
    if not (12 <= len(spans) <= 40):
        return set()
    text = "".join(_match_glyph([ink[y][x0 + a : x0 + b] for y in range(y0, y1 + 1)]) for a, b in spans)
    return set(PASSWORD_S.findall(text))


def _match_glyph(glyph: list[list[bool]]) -> str:
    gh = len(glyph)
    gw = len(glyph[0]) if glyph else 0
    if gh < 8 or gw < 4:
        return "?"
    tw, th = 8, 12
    bits = []
    for ty in range(th):
        y0 = int(ty * gh / th)
        y1 = max(y0 + 1, int((ty + 1) * gh / th))
        for tx in range(tw):
            x0 = int(tx * gw / tw)
            x1 = max(x0 + 1, int((tx + 1) * gw / tw))
            total = count = 0
            for y in range(y0, y1):
                for x in range(x0, x1):
                    total += int(glyph[y][x])
                    count += 1
            bits.append("1" if count and total / count >= 0.4 else "0")
    sample = "".join(bits)
    best_char, best = "?", -1
    for char, tmpl in GLYPHS.items():
        score = sum(a == b for a, b in zip(sample, tmpl, strict=False))
        if score > best:
            best, best_char = score, char
    return best_char if best >= 70 else "?"


def normalize_link(raw: str, base: str, origin: tuple[str, str, int | None]) -> str | None:
    raw = raw.strip().replace("&amp;", "&")
    if not raw or raw.startswith(("#", "data:", "javascript:", "mailto:", "tel:", "blob:")):
        return None
    url = urllib.parse.urljoin(base, raw)
    parsed = urllib.parse.urlsplit(url)
    if origin_of(url) != origin or parsed.scheme not in {"http", "https"}:
        return None
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))


def make_opener(origin: tuple[str, str, int | None], proxy: str | None) -> urllib.request.OpenerDirector:
    handlers: list[urllib.request.BaseHandler] = [SameOriginRedirect(origin)]
    if proxy:
        handlers.insert(0, urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    return urllib.request.build_opener(*handlers)


def fetch(
    opener: urllib.request.OpenerDirector,
    url: str,
    auth: str,
) -> tuple[str, bytes, str, str, int]:
    request = urllib.request.Request(
        url,
        headers={"Authorization": f"Basic {auth}", "User-Agent": "VisualpingCrawler/1.0"},
    )
    try:
        with opener.open(request, timeout=20) as response:
            return (
                response.geturl(),
                response.read(25_000_000),
                response.headers.get_content_type(),
                str(response.headers),
                getattr(response, "status", 200),
            )
    except urllib.error.HTTPError as exc:
        body = exc.read() if exc.fp else b""
        ctype = exc.headers.get_content_type() if exc.headers else "application/octet-stream"
        return url, body, ctype, str(exc.headers or ""), exc.code


def crawl(
    start: str,
    username: str,
    password: str,
    max_pages: int = 1000,
    target: int = 8,
    max_report: int = 100,
    proxy: str | None = None,
) -> dict[str, tuple[str, str]]:
    start = challenge_url(start)
    origin = origin_of(start)
    auth = base64.b64encode(f"{username}:{password}".encode()).decode()
    opener = make_opener(origin, None)
    geo_opener = make_opener(origin, proxy) if proxy else None
    queue = deque([start])
    queued = {start}
    seen: set[str] = set()
    sources: dict[str, tuple[str, str]] = {}
    report_fetches = 0

    while queue and len(seen) < max_pages:
        if target and len(sources) >= target:
            print(f"found all {target} password(s); stopping early", file=sys.stderr)
            break
        url = queue.popleft()
        if is_report(url):
            if report_fetches >= max_report:
                continue
            report_fetches += 1
        seen.add(url)
        final_url, data, content_type, header_text, status = fetch(opener, url, auth)
        if (
            status == 403
            and geo_opener is not None
            and b"only visible to Germany" in data
        ):
            print(f"geo-blocked {url}; retrying via proxy", file=sys.stderr)
            final_url, data, content_type, header_text, status = fetch(geo_opener, url, auth)
        elif status == 403 and b"only visible to Germany" in data and geo_opener is None:
            print(
                f"warning: {url} is Germany-only; pass --proxy with a DE HTTP proxy",
                file=sys.stderr,
            )

        print(f"fetched {url} ({status} {content_type}, {len(data)} bytes)", file=sys.stderr)
        for value, part in locate_passwords(data, header_text, content_type).items():
            if value == DECOY or value in sources:
                continue
            sources[value] = (url, part)

        links: list[str] = []
        for payload in decoded_payloads(data):
            for text in text_versions(payload):
                links.extend(find_text_urls(text))
                if "html" in content_type or "<html" in text[:1000].lower():
                    page = PageParser()
                    try:
                        page.feed(text)
                    except Exception as exc:
                        print(f"warning: malformed HTML at {url}: {exc}", file=sys.stderr)
                    links.extend(page.links)
                    if page.base:
                        final_url = urllib.parse.urljoin(final_url, page.base)
        for match in re.finditer(r"<(?:Link|Location):\s*<([^>]+)>", header_text, re.I):
            links.append(match.group(1))
        for raw in links:
            candidate = normalize_link(raw, final_url, origin)
            if not candidate or candidate in queued:
                continue
            queued.add(candidate)
            queue.append(candidate)

    if queue and len(seen) >= max_pages:
        print(f"warning: stopped at the {max_pages}-response safety limit", file=sys.stderr)
    if report_fetches >= max_report:
        print(f"stopped /report/ after {max_report} fetches", file=sys.stderr)
    return sources


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", nargs="?", default="https://www.google.com/url?q=http://54.214.7.161/&source=gmail")
    parser.add_argument("--username", default="gavin.xu")
    parser.add_argument("--password", default="ff7e59cf9e491430a6a6")
    parser.add_argument("--max-pages", type=int, default=10000)
    parser.add_argument("--max-report", type=int, default=100, help="max /report/ pages to fetch")
    parser.add_argument(
        "--proxy",
        default=os.environ.get("DE_PROXY") or os.environ.get("HTTP_PROXY"),
        help="HTTP proxy used to retry Germany-gated pages (or set DE_PROXY)",
    )
    args = parser.parse_args()
    results = crawl(
        args.url,
        args.username,
        args.password,
        args.max_pages,
        max_report=args.max_report,
        proxy=args.proxy,
    )
    print_summary(results)
    return 0 if len(results) == 8 else 1


def print_summary(sources: dict[str, tuple[str, str]]) -> None:
    print(f"\nfound {len(sources)} unique password(s)\n", flush=True)
    for i, value in enumerate(sorted(sources), start=1):
        url, part = sources[value]
        print(f"{i}. {value}")
        print(f"   page: {url}")
        print(f"   part: {part}")


if __name__ == "__main__":
    raise SystemExit(main())
