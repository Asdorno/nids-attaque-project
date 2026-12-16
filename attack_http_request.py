import requests
import time

TARGET = "http://194.31.143.184"

paths = [
    "/",
    "/admin",
    "/login",
    "/phpmyadmin",
    "/wp-login.php",
    "/.env",
    "/config",
    "/backup",
    "/api",
]

headers = {
    "User-Agent": "FBI-attack"
}

for path in paths:
    url = TARGET + path

    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=3,
            allow_redirects=False
        )

        print(
            f"{url} -> "
            f"HTTP {response.status_code} "
            f"({len(response.content)} octets)"
        )

    except requests.RequestException as e:
        print(f"{url} -> erreur : {e}")

    time.sleep(1)