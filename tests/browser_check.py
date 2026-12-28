"""The panel in a real browser, against a running panel and librtmp2-server.

Logs in, creates a stream, copies its publish URL, publishes to it with ffmpeg,
waits for the live statistics, adds and removes a player, deletes the stream
and logs out. Any script error, Content-Security-Policy violation or failed
request of the page fails the check. A screenshot of the last page is written
to BROWSER_SCREENSHOT when it fails.

Environment: PANEL_URL, PASSWORD, and optionally USERNAME, BROWSER_PATH (a
Chromium to use instead of Playwright's own) and BROWSER_SCREENSHOT.
"""

import os
import subprocess
import uuid

from playwright.sync_api import expect, sync_playwright

PANEL_URL = os.environ.get("PANEL_URL", "http://localhost:8000").rstrip("/")
USERNAME = os.environ.get("USERNAME", "admin")
PASSWORD = os.environ["PASSWORD"]
SCREENSHOT = os.environ.get("BROWSER_SCREENSHOT", "browser-check.png")
STREAM_ID = f"browser{uuid.uuid4().hex[:8]}"


def step(text):
    print(f"== {text}", flush=True)


def login(page, password):
    page.goto(f"{PANEL_URL}/login")
    page.get_by_placeholder("Username").fill(USERNAME)
    page.get_by_placeholder("Password").fill(password)
    page.get_by_role("button", name="Login").click()


def open_stream(page):
    page.goto(f"{PANEL_URL}/")
    page.locator(".accordion-button", has_text=STREAM_ID).click()
    panel = page.locator(".accordion-item", has_text=STREAM_ID)
    expect(panel.locator(".accordion-collapse.show")).to_be_visible()
    return panel


def check(page):
    step("a page without login leads to the login form")
    page.goto(f"{PANEL_URL}/streams/new")
    expect(page).to_have_url(f"{PANEL_URL}/login")

    step("a wrong password is refused")
    login(page, "not the password")
    expect(page.get_by_role("button", name="Login")).to_be_visible()

    step("login")
    login(page, PASSWORD)
    expect(page.get_by_role("link", name="Create Stream")).to_be_visible()

    step(f"create the stream {STREAM_ID}")
    page.get_by_role("link", name="Create Stream").click()
    page.locator("#id").fill(STREAM_ID)
    page.locator("#name").fill("Browser check")
    page.get_by_role("button", name="Create", exact=True).click()
    expect(page.get_by_role("heading", name="Stream Created")).to_be_visible()

    step("copy the publish URL")
    copy = page.locator("button.blur-text").first
    copy.click()
    copied = page.evaluate("navigator.clipboard.readText()")
    assert copied == copy.get_attribute("data-url"), copied
    key = page.locator("button.blur-text[data-url^='live_']").first.get_attribute("data-url")

    step("statistics of a live stream")
    url = copied if copied.endswith(key) else f"{copied.rstrip('/')}/{key}"
    publisher = subprocess.Popen(
        ["ffmpeg", "-hide_banner", "-loglevel", "warning", "-re",
         "-f", "lavfi", "-i", "testsrc2=size=640x360:rate=30",
         "-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p",
         "-g", "30", "-b:v", "1000k", "-t", "120", "-f", "flv", url],
        stdin=subprocess.DEVNULL,
    )
    try:
        panel = open_stream(page)
        expect(panel.locator(f"#stats-{STREAM_ID}")).to_contain_text("640", timeout=30_000)
    finally:
        publisher.kill()
        publisher.wait()

    step("add and remove a player")
    panel.locator("input[name=name]").fill("Second player")
    panel.get_by_role("button", name="Add Player").click()
    panel = open_stream(page)
    expect(panel).to_contain_text("Second player")
    panel.get_by_role("button", name="Delete Player").click()
    panel = open_stream(page)
    expect(panel).not_to_contain_text("Second player")

    step("delete the stream")
    panel.get_by_role("button", name="Delete Stream").click()
    expect(page.locator(".accordion-button", has_text=STREAM_ID)).to_have_count(0, timeout=30_000)
    # The list is also empty when the server could not be asked.
    expect(page.locator(".alert-danger")).to_have_count(0)

    step("logout")
    page.get_by_role("button", name="Logout").click()
    page.goto(f"{PANEL_URL}/")
    expect(page).to_have_url(f"{PANEL_URL}/login")


def on_console(message, errors):
    url = message.location.get("url") or ""
    # The browser asks for an icon by itself; the panel has none.
    if message.type == "error" and not url.endswith("/favicon.ico"):
        errors.append(f"console: {message.text} ({url})")


def main():
    errors = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=os.environ.get("BROWSER_PATH"))
        context = browser.new_context(permissions=["clipboard-read", "clipboard-write"])
        page = context.new_page()
        page.on("pageerror", lambda error: errors.append(f"script error: {error}"))
        page.on("console", lambda message: on_console(message, errors))
        page.on("dialog", lambda dialog: dialog.accept())
        try:
            check(page)
            if errors:
                raise SystemExit("The browser reported errors.")
        except BaseException:
            page.screenshot(path=SCREENSHOT, full_page=True)
            for error in errors:
                print(error)
            raise
        finally:
            browser.close()
    print("BROWSER OK")


if __name__ == "__main__":
    main()
