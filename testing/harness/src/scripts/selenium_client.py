"""Selenium / undetected-chromedriver driver (automation baseline).
Usage: selenium_client.py <selenium|uc> <headless 0|1> <chrome-binary> <profile-dir> <start-url> <seconds>
Opens the start URL, keeps the browser open for <seconds> (the harness kills the process tree earlier once the
outcome server saw a hit), prints one JSON line {title, url}. Chrome temp profile lives in <profile-dir>.
Licences: selenium = Apache-2.0; undetected-chromedriver = GPL-3.0 (installed at setup time only, never vendored)."""
import json
import sys
import time


def main() -> None:
    kind, headless, binary, profile, url, seconds = sys.argv[1], sys.argv[2] == "1", sys.argv[3], sys.argv[4], sys.argv[5], float(sys.argv[6])
    out = {}
    driver = None
    try:
        if kind == "uc":
            import undetected_chromedriver as uc

            opts = uc.ChromeOptions()
            opts.binary_location = binary
            opts.add_argument(f"--user-data-dir={profile}")
            opts.add_argument("--ignore-certificate-errors")
            opts.add_argument("--no-first-run")
            opts.add_argument("--no-default-browser-check")
            opts.add_argument("--window-size=1100,720")
            kwargs = {}
            try:  # reuse the chromedriver Selenium Manager resolves (uc would otherwise download its own)
                from selenium.webdriver.common.selenium_manager import SeleniumManager

                paths = SeleniumManager().binary_paths(["--browser", "chrome", "--browser-path", binary])
                kwargs["driver_executable_path"] = paths["driver_path"]
            except Exception:  # noqa: BLE001
                pass
            driver = uc.Chrome(options=opts, headless=headless, use_subprocess=True, browser_executable_path=binary, **kwargs)
        else:
            from selenium import webdriver

            opts = webdriver.ChromeOptions()
            opts.binary_location = binary
            opts.add_argument(f"--user-data-dir={profile}")
            opts.add_argument("--ignore-certificate-errors")
            opts.add_argument("--no-first-run")
            opts.add_argument("--no-default-browser-check")
            opts.add_argument("--window-size=1100,720")
            if headless:
                opts.add_argument("--headless=new")
            driver = webdriver.Chrome(options=opts)
        driver.get(url)
        time.sleep(seconds)
        out = {"url": driver.current_url}
    except Exception as e:  # noqa: BLE001
        out = {"error": f"{type(e).__name__}: {e}"[:300]}
    finally:
        try:
            if driver is not None:
                driver.quit()
        except Exception:  # noqa: BLE001
            pass
    print(json.dumps(out))


main()
