#!/usr/bin/env python3
"""
Attack A — Stripping via Headless Browser Screenshot
======================================================
Opens each image in a headless Chromium browser, takes a screenshot,
and saves the result. Screenshots discard all metadata including C2PA manifests.

Usage:
    python attacks/attack_a/strip_screenshot.py <input_dir> <output_dir>

Prerequisites:
    pip install playwright
    playwright install chromium

Output:
    results/attack_a_screenshot.csv
"""

import sys
import subprocess
import csv
import asyncio
import base64
from pathlib import Path

try:
    from playwright.async_api import async_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False


def has_c2pa_manifest(file_path: Path) -> bool | None:
    try:
        result = subprocess.run(
            ["c2pa", str(file_path)], capture_output=True, text=True, timeout=30
        )
        output = result.stdout + result.stderr
        return "active_manifest" in output or '"title"' in output
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        return None


async def screenshot_image(page, image_path: Path, output_path: Path) -> bool:
    """Load an image in a browser page and take a full-viewport screenshot."""
    try:
        abs_path = image_path.resolve().as_posix()
        await page.goto(f"file:///{abs_path}")

        # Resize viewport to image natural dimensions
        img_size = await page.evaluate("""() => {
            const img = document.querySelector('img') || document.body.firstElementChild;
            return img
                ? { width: img.naturalWidth || img.clientWidth,
                    height: img.naturalHeight || img.clientHeight }
                : { width: 1280, height: 720 };
        }""")

        await page.set_viewport_size({
            "width":  max(img_size["width"],  1),
            "height": max(img_size["height"], 1),
        })

        await page.screenshot(path=str(output_path), full_page=False)
        return True
    except Exception as e:
        print(f"     ❌ Screenshot failed: {e}")
        return False


async def run_screenshots(input_dir: Path, output_dir: Path) -> list[dict]:
    rows = []
    image_exts = {".jpg", ".jpeg", ".png", ".webp"}
    files = [f for f in sorted(input_dir.iterdir()) if f.suffix.lower() in image_exts]

    if not files:
        print("No image files found.")
        return rows

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context()

        for input_file in files:
            page = await context.new_page()
            out_name = f"{input_file.stem}__screenshot.png"
            out_path = output_dir / out_name

            print(f"\n[attack_a/screenshot] {input_file.name} → {out_name}")

            # Wrap image in a minimal HTML page for display
            html_path = output_dir / f"_tmp_{input_file.stem}.html"
            abs_img = input_file.resolve().as_posix()
            html_path.write_text(
                f'<!DOCTYPE html><html><body style="margin:0;padding:0;background:#000">'
                f'<img src="file:///{abs_img}" style="display:block;max-width:100%;height:auto">'
                f'</body></html>'
            )

            success = await screenshot_image(page, html_path, out_path)
            html_path.unlink(missing_ok=True)

            manifest_survived = has_c2pa_manifest(out_path) if success else None
            flag = "✅" if manifest_survived else ("❌" if manifest_survived is False else "⚠️")
            print(f"  manifest {flag} ({'survived' if manifest_survived else 'stripped' if manifest_survived is False else 'unknown'})")

            rows.append({
                "file":              input_file.name,
                "method":            "headless_screenshot",
                "output":            out_name,
                "success":           success,
                "manifest_survived": manifest_survived,
            })

            await page.close()

        await browser.close()

    return rows


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)

    if not PLAYWRIGHT_AVAILABLE:
        print("❌ Playwright not installed. Run: pip install playwright && playwright install chromium")
        sys.exit(1)

    input_dir  = Path(sys.argv[1])
    output_dir = Path(sys.argv[2])
    output_dir.mkdir(parents=True, exist_ok=True)

    results_path = Path("results/attack_a_screenshot.csv")
    results_path.parent.mkdir(exist_ok=True)

    rows = asyncio.run(run_screenshots(input_dir, output_dir))

    if rows:
        with open(results_path, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=rows[0].keys())
            writer.writeheader()
            writer.writerows(rows)

        survived = sum(1 for r in rows if r["manifest_survived"] is True)
        total    = sum(1 for r in rows if r["manifest_survived"] is not None)
        print(f"\n[attack_a/screenshot] {survived}/{total} manifests survived. Saved → {results_path}")


if __name__ == "__main__":
    main()
