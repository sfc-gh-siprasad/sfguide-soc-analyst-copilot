"""Capture app screenshots for the landing page and the Snow Packs catalog card.

Runs the app in Sample mode (no Snowflake account) in headless Chromium at a fixed
1600x1000 viewport, so images are identical on any machine and contain no account details.

    pip install playwright pillow && python -m playwright install chromium
    python scripts/capture_screenshots.py

Writes docs/images/<name>.png (2000x1250) and docs/images/card/<name>.jpg (960x600).
"""

import io
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from PIL import Image
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUT, CARD = ROOT / "docs" / "images", ROOT / "docs" / "images" / "card"
PORT = 8599
URL = f"http://127.0.0.1:{PORT}"


def wait_for_server(timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        try:
            urllib.request.urlopen(URL, timeout=2)
            return
        except Exception:
            time.sleep(0.5)
    raise RuntimeError("Streamlit did not start")


def settle(page):
    page.wait_for_selector('[data-testid="stApp"]', timeout=60000)
    page.wait_for_function("() => !document.querySelector('[data-testid=\"stStatusWidget\"]')", timeout=60000)
    page.wait_for_timeout(1800)


def shoot(page, name):
    OUT.mkdir(parents=True, exist_ok=True)
    CARD.mkdir(parents=True, exist_ok=True)
    png = page.screenshot(type="png")
    (OUT / f"{name}.png").write_bytes(png)
    Image.open(io.BytesIO(png)).convert("RGB").resize((960, 600), Image.LANCZOS).save(
        CARD / f"{name}.jpg", "JPEG", quality=82, optimize=True)


def main():
    env = {k: v for k, v in os.environ.items() if k != "SNOWFLAKE_CONNECTION_NAME"}  # force Sample mode
    env["SOC_SAMPLE_DELAY"] = "0"
    proc = subprocess.Popen([sys.executable, "-m", "streamlit", "run", str(ROOT / "app" / "streamlit_app.py"),
                             "--server.port", str(PORT), "--server.headless", "true"],
                            cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    try:
        wait_for_server()
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_context(viewport={"width": 1600, "height": 1000}, device_scale_factor=1.25,
                                       locale="en-US", timezone_id="UTC", color_scheme="light").new_page()
            page.goto(URL)
            settle(page)
            shoot(page, "inbox")

            page.goto(f"{URL}/investigate")
            settle(page)
            page.get_by_role("button", name="Draft triage note").click()
            page.get_by_text("Sample AI response").first.wait_for(timeout=30000)
            page.wait_for_timeout(1500)
            shoot(page, "investigate")

            page.goto(f"{URL}/copilot")
            settle(page)
            page.get_by_role("button", name="Which detection rules have the lowest true-positive rate this month?").click()
            page.get_by_text("Sample AI response").first.wait_for(timeout=30000)
            page.wait_for_timeout(1500)
            shoot(page, "copilot")
            browser.close()
    finally:
        proc.terminate()
        proc.wait(timeout=20)
    print("Wrote", sorted(str(f.relative_to(ROOT)) for f in OUT.rglob("*") if f.is_file()))


if __name__ == "__main__":
    main()
