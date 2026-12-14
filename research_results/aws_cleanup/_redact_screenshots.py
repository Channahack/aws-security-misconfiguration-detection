"""Copy operator console screenshots and write supervisor-facing redacted copies.

The two IAM credential captures are not copied. They contain an access-key
identifier and an account identifier, and they remain only in the operator's
screenshot folder.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from PIL import Image, ImageDraw

SOURCE = Path(r"C:\Users\basav\OneDrive\Scans\Pictures\Screenshots")
ROOT = Path(__file__).resolve().parent
ORIGINAL = ROOT / "original_screenshots"
REDACTED = ROOT / "redacted_screenshots"

FILES = {
    "Screenshot 2026-12-10 074338.png": "billing_dashboard_20261210T074302.png",
    "Screenshot 2026-12-10 074352.png": "credits_20261210T074352.png",
    "Screenshot 2026-12-10 074407.png": "budget_20261210T074407.png",
    "Screenshot 2026-12-10 074658.png": "ec2_instances_20261210T074658.png",
    "Screenshot 2026-12-10 074710.png": "ebs_volumes_20261210T074710.png",
    "Screenshot 2026-12-10 074721.png": "elastic_ip_20261210T074721.png",
    "Screenshot 2026-12-10 074738.png": "nat_gateways_20261210T074738.png",
    "Screenshot 2026-12-10 074749.png": "load_balancers_20261210T074749.png",
    "Screenshot 2026-12-10 074800.png": "s3_bucket_list_20261210T074800.png",
    "Screenshot 2026-12-10 074813.png": "security_groups_20261210T074813.png",
    "Screenshot 2026-12-10 074955.png": "s3_objects_empty_20261210T074955.png",
    "Screenshot 2026-12-10 075027.png": "s3_versioning_enabled_20261210T075027.png",
    "Screenshot 2026-12-10 075821.png": "charges_by_service_20261210T075821.png",
    "Screenshot 2026-12-10 075839.png": "credits_20261210T075839.png",
    "Screenshot 2026-12-10 075857.png": "budget_20261210T075857.png",
}


def mask(draw: ImageDraw.ImageDraw, box: tuple[int, int, int, int]) -> None:
    draw.rectangle(box, fill=(0, 0, 0))


def redact(name: str, image: Image.Image) -> Image.Image:
    copy = image.convert("RGB")
    draw = ImageDraw.Draw(copy)
    width, height = copy.size
    mask(draw, (max(0, width - 460), 0, width, 110))
    if name.startswith("security_groups"):
        mask(draw, (150, 60, int(width * 0.78), height))
    if name.startswith("credits"):
        mask(draw, (0, int(height * 0.42), int(width * 0.18), height))
    if name.startswith("elastic_ip"):
        mask(draw, (max(0, width - 620), 0, width, 140))
    return copy


def main() -> None:
    ORIGINAL.mkdir(parents=True, exist_ok=True)
    REDACTED.mkdir(parents=True, exist_ok=True)
    for source_name, target_name in FILES.items():
        source = SOURCE / source_name
        if not source.is_file():
            raise SystemExit(f"Missing screenshot: {source}")
        shutil.copy2(source, ORIGINAL / target_name)
        with Image.open(source) as image:
            redact(target_name, image).save(REDACTED / target_name, format="PNG")
        print(target_name, Image.open(source).size)


if __name__ == "__main__":
    main()
