"""Live smoke check for the analyst feedback and lesson publication loop."""

import os
from time import monotonic, sleep

import httpx


def test_learning() -> None:
    api_url = os.getenv("ASOC_API_URL", "http://localhost:8080")
    with httpx.Client(base_url=api_url, timeout=30) as client:
        login = client.post("/auth/login", data={
            "username": "admin",
            "password": os.getenv("ASOC_BENCHMARK_PASSWORD", "admin"),
        }).raise_for_status().json()
        client.headers["Authorization"] = f"Bearer {login['access_token']}"
        alert = client.post("/alerts", json={
            "raw_log": "Synthetic SMB access reported during a scheduled backup",
            "host_id": "app-01",
            "src_ip": "192.0.2.21",
            "dst_ip": "192.0.2.22",
        }).raise_for_status().json()
        alert_id = alert["alert_id"]

        with client.stream("GET", alert["stream_url"]) as response:
            response.raise_for_status()
            for line in response.iter_lines():
                if line == "event: done":
                    break
                if line in {"event: error", "event: timeout"}:
                    raise RuntimeError(f"Alert processing failed for {alert_id}")
            else:
                raise RuntimeError(f"Alert processing did not finish for {alert_id}")

        client.post(f"/incidents/{alert_id}/outcome", json={
            "confirmed_outcome": "FALSE_POSITIVE",
            "annotation": "Scheduled backup activity.",
        }).raise_for_status()

        deadline = monotonic() + 15
        while monotonic() < deadline:
            reviews = client.get("/reviews").raise_for_status().json()
            review = next((item for item in reviews if item["alert_id"] == alert_id), None)
            if review:
                break
            sleep(0.2)
        else:
            raise RuntimeError(f"No pending lesson review for {alert_id}")

        lesson_id = client.post(f"/reviews/{review['id']}/approve", json={}).raise_for_status().json()["lesson_id"]
        search = client.get("/lessons/search", params={
            "q": review["lesson_text"], "category": review["category"], "n_results": 20,
        }).raise_for_status().json()

        if not any(item["id"] == lesson_id for item in search):
            raise RuntimeError(f"Approved lesson {lesson_id} was absent from search")
        print(f"Completed incident {alert_id}; published and retrieved lesson {lesson_id}.")


if __name__ == "__main__":
    test_learning()
