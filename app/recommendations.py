"""Evidence-gated, advisory-only recommendation catalog."""

import json
from functools import lru_cache

from app.database import DATA_DIR


@lru_cache(maxsize=1)
def catalog() -> dict:
    item = json.loads((DATA_DIR / "recommendation_catalog_v1.json").read_text())
    if item["version"] != "recommendations-v1":
        raise ValueError("Unexpected recommendation catalog version")
    return item


def exposure_advice(result: dict) -> list[dict]:
    if result.get("status") != "available" or not result.get("features"):
        return []
    selected = []
    for item in catalog()["exposure"]:
        value = result["features"].get(item["feature"], 0)
        if value >= item.get("minimum", 1):
            selected.append({"message": item["message"],
                             "evidence": f"{item['feature']} = {value}",
                             "source": catalog()["sources"][item["source"]],
                             "catalog_version": catalog()["version"]})
    return selected


def attack_advice(flow: dict) -> list[dict]:
    if (flow.get("evaluation_status") != "supported" or not flow.get("category")
            or not flow.get("src_ip") or not flow.get("dst_ip")
            or not 0 < int(flow.get("dst_port") or 0) <= 65535):
        return []
    message = catalog()["attack"].get(flow["category"])
    if not message:
        return []
    return [{"message": message, "evidence":
             f"{flow['src_ip']} → {flow['dst_ip']}:{flow['dst_port']} · Zeek UID {flow['uid']}",
             "source": catalog()["sources"]["joint"],
             "catalog_version": catalog()["version"]}]
