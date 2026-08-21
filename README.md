# pwd-crawler

Same-origin crawler for the Visualping password challenge. It fetches the
challenge site, follows in-origin links, and extracts every `VISUALPING{...}`
password — including ones hidden in HTTP headers, HTML comments / `data-`
attributes, gzip/zlib/zip/base64 payloads, JavaScript char-code arrays, JPEG
EXIF fields, and pixels of banner PNG images (a tiny built-in OCR).

## Requirements

- Python >= 3.14
- No third-party dependencies (standard library only)

## Usage

```bash
python main.py --proxy http://95.181.160.39:80 --max-report 100
```

- `--proxy` retries pages that are gated to Germany (`403 … only visible to
  Germany`) through a German HTTP proxy. Non-gated pages still go out directly.
- `--max-report` caps how many pages under `/report/` are fetched (that path can
  be effectively unbounded), so the crawl always terminates.

The start URL, `--username`, and `--password` all have defaults baked into
`main.py`, so the command above is enough to run the challenge as-is.

## Options

| Option | Default | Purpose |
| --- | --- | --- |
| `url` (positional) | the challenge Google-redirect URL | Where to start crawling |
| `--username` | `gavin.xu` | HTTP Basic Auth user |
| `--password` | (baked-in) | HTTP Basic Auth password |
| `--max-pages` | `10000` | Hard cap on total responses (safety limit) |
| `--max-report` | `100` | Max pages fetched under `/report/` |
| `--proxy` | `$DE_PROXY` / `$HTTP_PROXY` | HTTP proxy for Germany-gated pages |

The proxy can also be supplied via the `DE_PROXY` (or `HTTP_PROXY`) environment
variable instead of `--proxy`.

## Output

Progress is printed to stderr (`fetched … (status content-type, bytes)`). When
the crawl finishes it prints a summary to stdout listing each unique password,
the page it was found on, and which part of the response it came from:

```
found 8 unique password(s)

1. VISUALPING{...}
   page: http://.../
   part: HTML comment
...
```

The known decoy `VISUALPING{0000deadbeef0000}` is excluded. The crawler stops
early as soon as all 8 passwords are found.

## Exit code

- `0` — exactly 8 unique passwords found
- `1` — otherwise

## Running with uv

```bash
uv run main.py --proxy http://95.181.160.39:80 --max-report 100
```
