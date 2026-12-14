"""Detection-time and computational performance evaluation.

This script reads the saved pipelines, the original dataset, the four-flag
rule, and the existing risk functions. It writes only this directory.

It does not retrain a model, edit the notebook, change the dataset, change
the train/test partition, change a risk weight, or change a threshold.
"""

from __future__ import annotations

import ctypes
import gc
import hashlib
import importlib.metadata
import json
import os
import platform
import subprocess
import sys
import time
import warnings
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn import __version__ as sklearn_version

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.data_loader import (  # noqa: E402
    MODELS_DIR,
    feature_columns,
    held_out_test,
    load_profiles,
    model_feature_frame,
    parse_vulnerabilities,
    verify_holdout_integrity,
)
from src.evaluation import benchmark_model, classification_metrics, rule_based_detector  # noqa: E402
from src.model_service import misconfiguration_scores  # noqa: E402
from src.risk_engine import (  # noqa: E402
    LEVELS,
    RISK_WEIGHTS,
    calculate_iam_risk,
    factor_summary,
    risk_level,
    risk_levels,
)
from src.schema import (  # noqa: E402
    DEFAULT_MODEL,
    DEFAULT_THRESHOLD,
    HELDOUT_PROFILE_ID_SHA256,
    MODEL_FILES,
    MODEL_NAMES,
)
from src.validation import validate_feature_frame  # noqa: E402

OUT_DIR = Path(__file__).resolve().parent
FIGURE_DIR = OUT_DIR / "figures"
PRIOR_METRICS = PROJECT_ROOT / "research_results" / "final_evaluation" / "model_performance_comparison.csv"
PRIOR_RULE = PROJECT_ROOT / "research_results" / "risk_evaluation" / "rule_based_baseline_comparison.csv"
PRIOR_HASHES = PROJECT_ROOT / "research_results" / "final_evaluation" / "protected_file_hashes.csv"
CV_RESULTS = PROJECT_ROOT / "results" / "four_model_cv_comparison.csv"

RANDOM_SEED = 42
WARMUP_REPEATS = 10
SINGLE_PROFILE_COUNT = 20
SINGLE_PROFILE_REPEATS = 100
BATCH_REPEATS = 30
LOAD_REPEATS = 30
BATCH_SIZES = (1, 10, 50, 100, 200, 500, 1000)
HELD_OUT_BATCH_LIMIT = 200
RULE_NAME = "Rule-based detector"
SELECTED_MODEL = "Random Forest"

DETECTORS = list(MODEL_NAMES) + [RULE_NAME]
COLOURS = {
    "Logistic Regression": "#1f4e79",
    "Decision Tree": "#5b8def",
    "Random Forest": "#c45911",
    "Gradient Boosting": "#2e7d4f",
    "Rule-based detector": "#6b4c9a",
}
STAGE_COLOURS = {
    "validation_and_preparation": "#4C78A8",
    "inference": "#F58518",
    "risk_score": "#54A24B",
    "severity_classification": "#B279A2",
    "result_preparation": "#E45756",
}
STAGE_LABELS = {
    "validation_and_preparation": "Validation and preparation",
    "inference": "Inference",
    "risk_score": "Risk score",
    "severity_classification": "Severity",
    "result_preparation": "Result preparation",
}
E2E_STAGES = (
    "validation_and_preparation",
    "inference",
    "risk_score",
    "severity_classification",
    "result_preparation",
)

warnings.filterwarnings("ignore", category=UserWarning)
warnings.filterwarnings("ignore", category=FutureWarning)


class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def log(message: str) -> None:
    print(message, flush=True)


def memory_status() -> dict:
    status = MEMORYSTATUSEX()
    status.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    if platform.system() != "Windows":
        raise RuntimeError("GlobalMemoryStatusEx is only read on Windows. No memory figure was assumed.")
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        raise OSError("GlobalMemoryStatusEx failed. Available memory was not assumed.")
    return {
        "total_bytes": int(status.ullTotalPhys),
        "available_bytes": int(status.ullAvailPhys),
        "load_percent": int(status.dwMemoryLoad),
    }


def as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def collect_cim() -> dict:
    if platform.system() != "Windows":
        raise RuntimeError(
            "Hardware specifications are collected from Windows CIM. "
            "This host is not Windows, so no hardware figure was assumed."
        )
    script = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$cpus = @(Get-CimInstance Win32_Processor)
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$dimms = @(Get-CimInstance Win32_PhysicalMemory)
$names = @($cpus | ForEach-Object { $_.Name.Trim() })
$payload = [pscustomobject]@{
  CpuNames = $names
  PhysicalCores = [int](($cpus | Measure-Object NumberOfCores -Sum).Sum)
  LogicalCores = [int](($cpus | Measure-Object NumberOfLogicalProcessors -Sum).Sum)
  MaxClockMHz = [int]$cpus[0].MaxClockSpeed
  OsVisibleMemoryBytes = [string]([int64]$cs.TotalPhysicalMemory)
  OsCaption = [string]$os.Caption
  OsVersion = [string]$os.Version
  OsArchitecture = [string]$os.OSArchitecture
  Dimms = @($dimms | ForEach-Object {
    [pscustomobject]@{
      BankLabel = [string]$_.BankLabel
      DeviceLocator = [string]$_.DeviceLocator
      CapacityBytes = [string]([int64]$_.Capacity)
      SpeedMHz = if ($null -eq $_.Speed) { $null } else { [int]$_.Speed }
      ConfiguredClockSpeedMHz = if ($null -eq $_.ConfiguredClockSpeed) { $null } else { [int]$_.ConfiguredClockSpeed }
      Manufacturer = ([string]$_.Manufacturer).Trim()
      PartNumber = ([string]$_.PartNumber).Trim()
    }
  })
}
$payload | ConvertTo-Json -Compress -Depth 6
"""
    completed = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8-sig",
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise RuntimeError(f"Windows CIM query failed. Hardware was not assumed. {detail}")
    try:
        payload = json.loads(completed.stdout.strip())
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            "Windows CIM query did not return JSON. Hardware was not assumed. "
            + completed.stdout[:400]
        ) from exc
    payload["CpuNames"] = [str(name).strip() for name in as_list(payload.get("CpuNames"))]
    payload["Dimms"] = as_list(payload.get("Dimms"))
    for dimm in payload["Dimms"]:
        dimm["CapacityBytes"] = int(dimm["CapacityBytes"])
        dimm["Manufacturer"] = str(dimm.get("Manufacturer") or "").strip()
        dimm["PartNumber"] = str(dimm.get("PartNumber") or "").strip()
    payload["OsVisibleMemoryBytes"] = int(payload["OsVisibleMemoryBytes"])
    payload["PhysicalCores"] = int(payload["PhysicalCores"])
    payload["LogicalCores"] = int(payload["LogicalCores"])
    payload["MaxClockMHz"] = int(payload["MaxClockMHz"])
    if not payload["CpuNames"] or payload["PhysicalCores"] <= 0 or payload["LogicalCores"] <= 0:
        raise RuntimeError("CIM returned an empty processor description. Hardware was not assumed.")
    if not payload["Dimms"]:
        raise RuntimeError("CIM returned no physical memory modules. Installed RAM was not assumed.")
    return payload


def package_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "not installed"


def thread_environment() -> dict:
    keys = (
        "OMP_NUM_THREADS",
        "MKL_NUM_THREADS",
        "OPENBLAS_NUM_THREADS",
        "NUMEXPR_NUM_THREADS",
    )
    return {key: os.environ.get(key) for key in keys}


def collect_specifications() -> dict:
    cim = collect_cim()
    live_memory = memory_status()
    clock = time.get_clock_info("perf_counter")
    if not clock.monotonic:
        raise RuntimeError("perf_counter is not monotonic on this interpreter. The benchmark was stopped.")
    installed_bytes = int(sum(int(dimm["CapacityBytes"]) for dimm in cim["Dimms"]))
    model_files = []
    for name in MODEL_NAMES:
        path = MODELS_DIR / MODEL_FILES[name]
        if not path.is_file():
            raise FileNotFoundError(f"Saved model is missing: {path}")
        model_files.append(
            {
                "model": name,
                "file_name": path.name,
                "bytes": int(path.stat().st_size),
            }
        )
    return {
        "collected_at_utc": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "cpu_model": " | ".join(cim["CpuNames"]),
        "cpu_names": cim["CpuNames"],
        "physical_cores": cim["PhysicalCores"],
        "logical_cores": cim["LogicalCores"],
        "python_os_cpu_count": os.cpu_count(),
        "cim_max_clock_mhz": cim["MaxClockMHz"],
        "cim_max_clock_note": (
            "MaxClockSpeed is the value returned by Win32_Processor. "
            "It was not measured from the processor during the timed calls."
        ),
        "installed_memory_bytes": installed_bytes,
        "installed_memory_gib": installed_bytes / (1024**3),
        "memory_modules": cim["Dimms"],
        "os_visible_memory_bytes_cim": cim["OsVisibleMemoryBytes"],
        "os_visible_memory_bytes_global_memory_status": live_memory["total_bytes"],
        "operating_system_caption": str(cim["OsCaption"]).strip(),
        "operating_system_version": str(cim["OsVersion"]).strip(),
        "operating_system_architecture": str(cim["OsArchitecture"]).strip(),
        "platform_platform": platform.platform(),
        "python_version": platform.python_version(),
        "python_version_full": sys.version,
        "packages": {
            "scikit-learn": sklearn_version,
            "pandas": pd.__version__,
            "numpy": np.__version__,
            "joblib": importlib.metadata.version("joblib"),
            "matplotlib": matplotlib.__version__,
            "streamlit": package_version("streamlit"),
        },
        "model_files": model_files,
        "timer": {
            "function": "time.perf_counter_ns",
            "implementation": clock.implementation,
            "monotonic": bool(clock.monotonic),
            "adjustable": bool(clock.adjustable),
            "resolution_seconds": float(clock.resolution),
        },
        "thread_environment": thread_environment(),
        "process_affinity_pinned": False,
        "garbage_collection_disabled_during_timing": False,
        "random_seed": RANDOM_SEED,
        "warmup_repetitions_repeated_call": WARMUP_REPEATS,
        "single_profile_count": SINGLE_PROFILE_COUNT,
        "single_profile_measured_repetitions": SINGLE_PROFILE_REPEATS,
        "batch_measured_repetitions": BATCH_REPEATS,
        "loading_measured_repetitions": LOAD_REPEATS,
        "batch_sizes": list(BATCH_SIZES),
        "selected_model_preserved": SELECTED_MODEL,
        "default_threshold": DEFAULT_THRESHOLD,
        "memory_samples": [
            {
                "label": "during_specification_collection",
                "available_bytes": live_memory["available_bytes"],
                "total_bytes": live_memory["total_bytes"],
                "load_percent": live_memory["load_percent"],
            }
        ],
    }


def remember_memory(specs: dict, label: str) -> None:
    live = memory_status()
    specs["memory_samples"].append(
        {
            "label": label,
            "available_bytes": live["available_bytes"],
            "total_bytes": live["total_bytes"],
            "load_percent": live["load_percent"],
        }
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def protected_paths() -> list[Path]:
    files: set[Path] = set()
    manifest = pd.read_csv(PRIOR_HASHES)
    for relative in manifest["relative_path"].astype(str):
        path = (PROJECT_ROOT / relative).resolve()
        if path.is_file():
            files.add(path)
    extra_roots = [
        PROJECT_ROOT / "src",
        PROJECT_ROOT / "models",
        PROJECT_ROOT / "results",
        PROJECT_ROOT / "research_results" / "final_evaluation",
        PROJECT_ROOT / "research_results" / "risk_evaluation",
    ]
    named = [
        PROJECT_ROOT / "01_IAM_Data_Exploration.ipynb",
        PROJECT_ROOT / "01_iam_dataset.json",
        PROJECT_ROOT / "02_iam_dataset.csv",
        PROJECT_ROOT / "03_dataset_summary.json",
        PROJECT_ROOT / "04_generate_iam_dataset.py",
    ]
    for root in extra_roots:
        if not root.exists():
            continue
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            if path.is_relative_to(OUT_DIR):
                continue
            files.add(path.resolve())
    for path in named:
        if not path.is_file():
            raise FileNotFoundError(f"Required research file is missing: {path}")
        files.add(path.resolve())
    return sorted(files)


def hash_files(paths: list[Path]) -> dict[str, dict]:
    records = {}
    for path in paths:
        records[str(path.relative_to(PROJECT_ROOT)).replace("\\", "/")] = {
            "sha256": sha256_file(path),
            "bytes": int(path.stat().st_size),
        }
    return records


def compare_hashes(before: dict, after: dict) -> dict:
    changed = sorted(set(before) | set(after) - set(before).intersection(after) or set())
    # The expression above is easy to get wrong. Compare explicitly.
    changed = []
    for key in sorted(set(before) | set(after)):
        left = before.get(key)
        right = after.get(key)
        if left != right:
            changed.append(key)
    return {"identical": not changed, "changed_paths": changed, "file_count": len(before)}


def manifest_differences(current: dict) -> list[dict]:
    manifest = pd.read_csv(PRIOR_HASHES)
    differences = []
    for row in manifest.itertuples(index=False):
        relative = str(row.relative_path).replace("\\", "/")
        recorded = str(row.sha256)
        live = current.get(relative)
        if live is None:
            differences.append({"relative_path": relative, "status": "missing"})
            continue
        if live["sha256"] != recorded or int(live["bytes"]) != int(row.bytes):
            differences.append(
                {
                    "relative_path": relative,
                    "status": "differs_from_stored_manifest",
                    "stored_sha256": recorded,
                    "current_sha256": live["sha256"],
                }
            )
    return differences


def guard_experiment() -> dict:
    if abs(float(DEFAULT_THRESHOLD) - 0.5) > 1e-12:
        raise RuntimeError("DEFAULT_THRESHOLD is not 0.50. The benchmark was stopped.")
    if DEFAULT_MODEL != SELECTED_MODEL:
        raise RuntimeError("The project default model is not Random Forest. The benchmark was stopped.")
    expected_weights = {
        "has_full_admin": 30,
        "has_public_principal": 25,
        "has_passrole_wildcard": 20,
        "has_wildcard_resource": 10,
        "has_wildcard_action": 10,
    }
    observed = {column: int(points) for column, points, _title, _detail in RISK_WEIGHTS}
    if observed != expected_weights:
        raise RuntimeError("Risk-weight catalogue differs from the notebook values. The benchmark was stopped.")
    expected_levels = (
        ("Low", 0, 19),
        ("Medium", 20, 39),
        ("High", 40, 69),
        ("Critical", 70, 100),
    )
    if tuple((name, int(low), int(high)) for name, low, high in LEVELS) != expected_levels:
        raise RuntimeError("Risk bands differ from the notebook values. The benchmark was stopped.")
    guard_row = pd.DataFrame(
        [
            {
                "has_full_admin": 1,
                "has_public_principal": 0,
                "has_passrole_wildcard": 0,
                "priv_esc_action_count": 1,
                "has_wildcard_resource": 1,
                "has_wildcard_action": 0,
                "mfa_enabled": 0,
                "is_prod": 1,
            }
        ]
    )
    guard_score = float(calculate_iam_risk(guard_row).iloc[0])
    if guard_score != 75.0 or risk_level(guard_score) != "Critical":
        raise RuntimeError(
            f"The live risk function returned {guard_score} / {risk_level(guard_score)}. "
            "Expected 75 and Critical for the guard vector. The benchmark was stopped."
        )
    flagged = pd.DataFrame(
        [{"has_full_admin": 0, "has_public_principal": 0, "has_passrole_wildcard": 0, "uses_notaction": 1}]
    )
    clear = flagged.copy()
    clear["uses_notaction"] = 0
    if int(rule_based_detector(flagged)[0]) != 1 or int(rule_based_detector(clear)[0]) != 0:
        raise RuntimeError("The four-flag rule did not match its documented behaviour. The benchmark was stopped.")
    integrity = verify_holdout_integrity()
    if not integrity["ok"] or integrity["digest"] != HELDOUT_PROFILE_ID_SHA256:
        raise RuntimeError(f"Held-out partition check failed: {integrity}")
    cv = pd.read_csv(CV_RESULTS)
    winner = cv.loc[cv["CV F1"].idxmax(), "Model"]
    if winner != SELECTED_MODEL:
        raise RuntimeError(
            f"Training-set CV F1 is led by {winner}, not Random Forest. "
            "The benchmark was stopped rather than selecting a different model."
        )
    return {"holdout": integrity, "guard_risk_score": guard_score, "cv_winner": str(winner)}


def summarise(elapsed_ns) -> dict:
    values = np.asarray(list(elapsed_ns), dtype=np.float64)
    if values.size < 2:
        raise RuntimeError("A summary needs at least two measured repetitions.")
    millis = values / 1_000_000.0
    return {
        "n": int(millis.size),
        "mean_ms": float(millis.mean()),
        "median_ms": float(np.median(millis)),
        "std_ms": float(millis.std(ddof=1)),
        "min_ms": float(millis.min()),
        "max_ms": float(millis.max()),
        "p95_ms": float(np.percentile(millis, 95, method="linear")),
    }


def with_throughput(stats: dict, batch_size: int) -> dict:
    enriched = dict(stats)
    enriched["batch_size"] = int(batch_size)
    enriched["mean_ms_per_profile"] = float(stats["mean_ms"] / batch_size)
    enriched["profiles_per_second"] = float(batch_size / (stats["mean_ms"] / 1000.0))
    return enriched


def time_repeated(action, repeats: int, warmup: int) -> list[int]:
    for _ in range(warmup):
        action()
    gc.collect()
    samples = []
    for _ in range(repeats):
        started = time.perf_counter_ns()
        action()
        samples.append(time.perf_counter_ns() - started)
    return samples


def time_calls(calls: list, warmup: int) -> list[int]:
    if warmup > len(calls):
        raise RuntimeError("Warm-up count exceeds the prepared call list.")
    for action in calls[:warmup]:
        action()
    gc.collect()
    samples = []
    for action in calls:
        started = time.perf_counter_ns()
        action()
        samples.append(time.perf_counter_ns() - started)
    return samples


def append_raw(rows: list, experiment: str, detector: str, stage: str, samples: list[int], batch_size, data_source: str, profile_ids=None) -> None:
    for index, elapsed in enumerate(samples):
        rows.append(
            {
                "experiment": experiment,
                "detector": detector,
                "batch_size": batch_size,
                "stage": stage,
                "repetition": index + 1,
                "profile_id": "" if profile_ids is None else profile_ids[index],
                "elapsed_ns": int(elapsed),
                "data_source": data_source,
            }
        )


def id_digest(profile_ids: list[str]) -> str:
    payload = "\n".join(profile_ids)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def select_inputs() -> dict:
    full = load_profiles().sort_values("profile_id", kind="mergesort").reset_index(drop=True)
    held = held_out_test().sort_values("profile_id", kind="mergesort").reset_index(drop=True)
    if len(full) != 1000 or len(held) != 200:
        raise RuntimeError("Expected 1,000 profiles and a 200-row held-out partition.")
    n_positive = int(round(SINGLE_PROFILE_COUNT * float(held["label"].mean())))
    n_positive = min(max(n_positive, 1), SINGLE_PROFILE_COUNT - 1)
    positives = held.loc[held["label"] == 1]
    negatives = held.loc[held["label"] == 0]
    chosen = pd.concat(
        [
            negatives.sample(n=SINGLE_PROFILE_COUNT - n_positive, random_state=RANDOM_SEED),
            positives.sample(n=n_positive, random_state=RANDOM_SEED),
        ],
        axis=0,
    )
    chosen = chosen.sort_values("profile_id", kind="mergesort").reset_index(drop=True)
    if len(chosen) != SINGLE_PROFILE_COUNT:
        raise RuntimeError("Single-profile selection did not return 20 profiles.")
    if chosen["profile_id"].duplicated().any():
        raise RuntimeError("Single-profile selection produced duplicate IDs.")
    batches = {}
    for size in BATCH_SIZES:
        if size <= HELD_OUT_BATCH_LIMIT:
            frame = held.iloc[:size].copy()
            source = "held_out_test"
        else:
            frame = full.iloc[:size].copy()
            source = "full_dataset_timing_only"
        if len(frame) != size:
            raise RuntimeError(f"Batch {size} has {len(frame)} rows.")
        batches[size] = {
            "frame": frame,
            "data_source": source,
            "profile_ids": frame["profile_id"].astype(str).tolist(),
            "profile_id_sha256": id_digest(frame["profile_id"].astype(str).tolist()),
        }
    held_ids = set(held["profile_id"].astype(str))
    for size, batch in batches.items():
        if batch["data_source"] == "held_out_test":
            if not set(batch["profile_ids"]).issubset(held_ids):
                raise RuntimeError(f"Batch {size} escaped the held-out partition.")
        else:
            # Larger batches are timing-only. Do not score them.
            batch["accuracy_calculated"] = False
    return {
        "full": full,
        "held": held,
        "chosen": chosen,
        "chosen_ids": chosen["profile_id"].astype(str).tolist(),
        "n_positive": int((chosen["label"] == 1).sum()),
        "n_negative": int((chosen["label"] == 0).sum()),
        "chosen_digest": id_digest(chosen["profile_id"].astype(str).tolist()),
        "batches": batches,
    }


def benchmark_loading(raw_rows: list) -> dict:
    import joblib

    summary = {}
    for name in MODEL_NAMES:
        path = MODELS_DIR / MODEL_FILES[name]
        size_before = int(path.stat().st_size)

        def load_once(path=path) -> int:
            started = time.perf_counter_ns()
            model = joblib.load(path)
            elapsed = time.perf_counter_ns() - started
            del model
            return elapsed

        first_ns = load_once()
        append_raw(
            raw_rows,
            "model_loading",
            name,
            "first_observed_in_process",
            [first_ns],
            "",
            "model_file",
        )
        for _ in range(WARMUP_REPEATS):
            load_once()
        gc.collect()
        samples = [load_once() for _ in range(LOAD_REPEATS)]
        if int(path.stat().st_size) != size_before:
            raise RuntimeError(f"Model file size changed during loading: {path.name}")
        append_raw(raw_rows, "model_loading", name, "warm_deserialisation", samples, "", "model_file")
        stats = summarise(samples)
        stats.update(
            {
                "model": name,
                "file_name": path.name,
                "file_bytes": size_before,
                "first_observed_in_process_ms": first_ns / 1_000_000.0,
                "measurement_kind": "warm_cached_deserialisation",
            }
        )
        summary[name] = stats
        log(f"  loaded {name}: median {stats['median_ms']:.3f} ms")
    return summary


def load_resident_models() -> dict:
    import joblib

    loaded = {}
    for name in MODEL_NAMES:
        loaded[name] = joblib.load(MODELS_DIR / MODEL_FILES[name])
        if "preprocessor" not in loaded[name].named_steps or "classifier" not in loaded[name].named_steps:
            raise RuntimeError(f"{name} does not expose preprocessor and classifier steps.")
    return loaded


def rotating_closures(frames: list, consumer, cycles: int) -> list:
    calls = []
    for _ in range(cycles):
        for frame in frames:
            calls.append(lambda frame=frame: consumer(frame))
    return calls


def per_profile(samples: list[int], profile_ids: list[str]) -> dict[str, dict]:
    buckets: dict[str, list[int]] = {}
    for elapsed, profile_id in zip(samples, profile_ids):
        buckets.setdefault(profile_id, []).append(elapsed)
    return {profile_id: summarise(values) for profile_id, values in buckets.items()}


def benchmark_single(models: dict, chosen: pd.DataFrame, raw_rows: list) -> dict:
    ids = chosen["profile_id"].astype(str).tolist()
    rule_frames = [chosen.iloc[[index]].copy() for index in range(len(chosen))]
    feature_frames = [model_feature_frame(frame) for frame in rule_frames]
    measured_cycles = SINGLE_PROFILE_REPEATS // SINGLE_PROFILE_COUNT
    if measured_cycles * SINGLE_PROFILE_COUNT != SINGLE_PROFILE_REPEATS:
        raise RuntimeError("Single-profile repetitions must divide evenly across the selected profiles.")
    warmup_cycles = 1
    if warmup_cycles * SINGLE_PROFILE_COUNT < WARMUP_REPEATS:
        raise RuntimeError("Single-profile warm-up is below 10 calls.")
    measured_ids = ids * measured_cycles
    headline = {}
    components = {}

    def run_rotation(experiment, detector, stage, frames, consumer):
        warmup_calls = rotating_closures(frames, consumer, warmup_cycles)
        measured_calls = rotating_closures(frames, consumer, measured_cycles)
        for action in warmup_calls:
            action()
        gc.collect()
        samples = []
        for action in measured_calls:
            started = time.perf_counter_ns()
            action()
            samples.append(time.perf_counter_ns() - started)
        append_raw(raw_rows, experiment, detector, stage, samples, 1, "held_out_test", measured_ids)
        return samples

    for name in MODEL_NAMES:
        model = models[name]
        preprocessor = model.named_steps["preprocessor"]
        classifier = model.named_steps["classifier"]
        transformed = [preprocessor.transform(frame) for frame in feature_frames]
        predict_samples = run_rotation("single_profile", name, "pipeline_predict", feature_frames, model.predict)
        prep_samples = run_rotation(
            "single_profile",
            name,
            "feature_frame_preparation",
            rule_frames,
            model_feature_frame,
        )
        transform_samples = run_rotation(
            "single_profile",
            name,
            "preprocessor_transform",
            feature_frames,
            preprocessor.transform,
        )
        classify_samples = run_rotation(
            "single_profile",
            name,
            "classifier_predict",
            transformed,
            classifier.predict,
        )
        headline[name] = summarise(predict_samples)
        headline[name]["per_profile"] = per_profile(predict_samples, measured_ids)
        components[name] = {
            "feature_frame_preparation": summarise(prep_samples),
            "preprocessor_transform": summarise(transform_samples),
            "classifier_predict": summarise(classify_samples),
        }
        log(f"  single {name}: median {headline[name]['median_ms']:.4f} ms")

    rule_samples = run_rotation("single_profile", RULE_NAME, "rule_detect", rule_frames, rule_based_detector)
    headline[RULE_NAME] = summarise(rule_samples)
    headline[RULE_NAME]["per_profile"] = per_profile(rule_samples, measured_ids)
    components[RULE_NAME] = {}
    log(f"  single {RULE_NAME}: median {headline[RULE_NAME]['median_ms']:.4f} ms")
    return {"headline": headline, "components": components, "profile_ids": ids, "measured_ids": measured_ids}


def benchmark_batches(models: dict, batches: dict, raw_rows: list) -> dict:
    summary = {name: {} for name in DETECTORS}
    components = {name: {} for name in MODEL_NAMES}
    for size in BATCH_SIZES:
        batch = batches[size]
        frame = batch["frame"]
        source = batch["data_source"]
        feature_frame = model_feature_frame(frame)
        for name in MODEL_NAMES:
            model = models[name]
            preprocessor = model.named_steps["preprocessor"]
            classifier = model.named_steps["classifier"]
            transformed = preprocessor.transform(feature_frame)
            predict_samples = time_repeated(lambda model=model, features=feature_frame: model.predict(features), BATCH_REPEATS, WARMUP_REPEATS)
            transform_samples = time_repeated(
                lambda preprocessor=preprocessor, features=feature_frame: preprocessor.transform(features),
                BATCH_REPEATS,
                WARMUP_REPEATS,
            )
            classify_samples = time_repeated(
                lambda classifier=classifier, matrix=transformed: classifier.predict(matrix),
                BATCH_REPEATS,
                WARMUP_REPEATS,
            )
            prepare_samples = time_repeated(lambda current=frame: model_feature_frame(current), BATCH_REPEATS, WARMUP_REPEATS)
            append_raw(raw_rows, "batch_inference", name, "pipeline_predict", predict_samples, size, source)
            append_raw(raw_rows, "batch_inference", name, "preprocessor_transform", transform_samples, size, source)
            append_raw(raw_rows, "batch_inference", name, "classifier_predict", classify_samples, size, source)
            append_raw(raw_rows, "batch_inference", name, "feature_frame_preparation", prepare_samples, size, source)
            summary[name][size] = with_throughput(summarise(predict_samples), size)
            summary[name][size]["data_source"] = source
            components[name][size] = {
                "preprocessor_transform": with_throughput(summarise(transform_samples), size),
                "classifier_predict": with_throughput(summarise(classify_samples), size),
                "feature_frame_preparation": with_throughput(summarise(prepare_samples), size),
            }
        rule_samples = time_repeated(lambda current=frame: rule_based_detector(current), BATCH_REPEATS, WARMUP_REPEATS)
        append_raw(raw_rows, "batch_inference", RULE_NAME, "rule_detect", rule_samples, size, source)
        summary[RULE_NAME][size] = with_throughput(summarise(rule_samples), size)
        summary[RULE_NAME][size]["data_source"] = source
        log(f"  batch {size}: done")
    return {"headline": summary, "components": components}


def benchmark_risk(batches: dict, raw_rows: list) -> dict:
    summary = {"risk_score": {}, "severity_classification": {}, "combined": {}}
    for size in BATCH_SIZES:
        frame = batches[size]["frame"]
        source = batches[size]["data_source"]
        prepared_scores = calculate_iam_risk(frame)
        score_samples = time_repeated(lambda current=frame: calculate_iam_risk(current), BATCH_REPEATS, WARMUP_REPEATS)
        severity_samples = time_repeated(lambda scores=prepared_scores: risk_levels(scores), BATCH_REPEATS, WARMUP_REPEATS)

        def combined(current=frame):
            scores = calculate_iam_risk(current)
            return risk_levels(scores)

        combined_samples = time_repeated(combined, BATCH_REPEATS, WARMUP_REPEATS)
        append_raw(raw_rows, "risk_engine", "heuristic_risk", "risk_score", score_samples, size, source)
        append_raw(raw_rows, "risk_engine", "heuristic_risk", "severity_classification", severity_samples, size, source)
        append_raw(raw_rows, "risk_engine", "heuristic_risk", "combined", combined_samples, size, source)
        summary["risk_score"][size] = with_throughput(summarise(score_samples), size)
        summary["severity_classification"][size] = with_throughput(summarise(severity_samples), size)
        summary["combined"][size] = with_throughput(summarise(combined_samples), size)
        for stage in summary:
            summary[stage][size]["data_source"] = source
    return summary


def prepare_ml(raw: pd.DataFrame):
    validated = validate_feature_frame(raw)
    if not validated.ok or validated.frame is None:
        raise RuntimeError("Validation failed: " + "; ".join(validated.errors))
    return validated.frame, model_feature_frame(validated.frame)


def prepare_rule(raw: pd.DataFrame):
    validated = validate_feature_frame(raw)
    if not validated.ok or validated.frame is None:
        raise RuntimeError("Validation failed: " + "; ".join(validated.errors))
    return validated.frame


def infer_model(model, features: pd.DataFrame):
    scores = misconfiguration_scores(model, features)
    labels = np.asarray(model.predict(features)).astype(int)
    return labels, scores


def infer_rule(frame: pd.DataFrame):
    labels = np.asarray(rule_based_detector(frame)).astype(int)
    scores = np.full(len(frame), np.nan)
    return labels, scores


def build_results(frame, labels, scores, risk, levels, detector: str) -> pd.DataFrame:
    assessed = frame.copy()
    assessed["prediction"] = np.asarray(labels).astype(int)
    assessed["prediction_label"] = assessed["prediction"].map({0: "Compliant", 1: "Misconfigured"})
    assessed["misconfiguration_score"] = scores
    assessed["decision_threshold"] = DEFAULT_THRESHOLD
    assessed["threshold_adjusted"] = False
    assessed["model_name"] = detector
    assessed["risk_score"] = pd.Series(risk).to_numpy()
    assessed["risk_level"] = pd.Series(levels).to_numpy()
    assessed["risk_factors"] = assessed.apply(factor_summary, axis=1)
    if "label" in assessed.columns:
        assessed["synthetic_label"] = assessed["label"].map({0: "Compliant", 1: "Misconfigured"})
    if "vulnerabilities" in assessed.columns:
        assessed["vulnerability_tags"] = assessed["vulnerabilities"].map(
            lambda value: "|".join(parse_vulnerabilities(value))
        )
    return assessed


def combined_upload(detector: str, model, raw: pd.DataFrame) -> pd.DataFrame:
    if detector == RULE_NAME:
        validated = prepare_rule(raw)
        labels, scores = infer_rule(validated)
    else:
        validated, features = prepare_ml(raw)
        labels, scores = infer_model(model, features)
    risk = calculate_iam_risk(validated)
    levels = risk_levels(risk)
    return build_results(validated, labels, scores, risk, levels, detector)


def combined_in_memory(detector: str, model, raw: pd.DataFrame) -> pd.DataFrame:
    if detector == RULE_NAME:
        labels, scores = infer_rule(raw)
        working = raw
    else:
        features = model_feature_frame(raw)
        labels, scores = infer_model(model, features)
        working = raw
    risk = calculate_iam_risk(working)
    levels = risk_levels(risk)
    return build_results(working, labels, scores, risk, levels, detector)


def benchmark_end_to_end(models: dict, inputs: dict, raw_rows: list) -> dict:
    chosen = inputs["chosen"]
    ids = inputs["chosen_ids"]
    frames = [chosen.iloc[[index]].copy() for index in range(len(chosen))]
    measured_cycles = SINGLE_PROFILE_REPEATS // SINGLE_PROFILE_COUNT
    measured_ids = ids * measured_cycles
    single = {name: {} for name in DETECTORS}
    batched = {name: {} for name in DETECTORS}

    def rotation(detector, stage, consumer):
        warmup_calls = rotating_closures(frames, consumer, 1)
        measured_calls = rotating_closures(frames, consumer, measured_cycles)
        for action in warmup_calls:
            action()
        gc.collect()
        samples = []
        for action in measured_calls:
            started = time.perf_counter_ns()
            action()
            samples.append(time.perf_counter_ns() - started)
        append_raw(raw_rows, "end_to_end_single", detector, stage, samples, 1, "held_out_test", measured_ids)
        return summarise(samples)

    for name in DETECTORS:
        model = models.get(name)
        log(f"  end-to-end single {name}")
        if name == RULE_NAME:
            prepared = [prepare_rule(frame) for frame in frames]
            labels_scores = [infer_rule(frame) for frame in prepared]
            single[name]["validation_and_preparation"] = rotation(name, "validation_and_preparation", prepare_rule)
            single[name]["inference"] = rotation(name, "inference", infer_rule)
        else:
            prepared_pairs = [prepare_ml(frame) for frame in frames]
            prepared = [pair[0] for pair in prepared_pairs]
            features = [pair[1] for pair in prepared_pairs]
            labels_scores = [infer_model(model, feature) for feature in features]
            single[name]["validation_and_preparation"] = rotation(
                name,
                "validation_and_preparation",
                prepare_ml,
            )
            inference_samples_calls_warmup = rotating_closures(features, lambda feature, model=model: infer_model(model, feature), 1)
            inference_samples_calls = rotating_closures(features, lambda feature, model=model: infer_model(model, feature), measured_cycles)
            for action in inference_samples_calls_warmup:
                action()
            gc.collect()
            samples = []
            for action in inference_samples_calls:
                started = time.perf_counter_ns()
                action()
                samples.append(time.perf_counter_ns() - started)
            append_raw(raw_rows, "end_to_end_single", name, "inference", samples, 1, "held_out_test", measured_ids)
            single[name]["inference"] = summarise(samples)

        risks = [calculate_iam_risk(frame) for frame in prepared]
        levels = [risk_levels(score) for score in risks]
        single[name]["risk_score"] = rotation(name, "risk_score", calculate_iam_risk)
        # Severity and result preparation need precomputed inputs. Time those
        # on the rotating prepared rows, not by calling them on the raw frame.
        severity_warmup = rotating_closures(risks, risk_levels, 1)
        severity_calls = rotating_closures(risks, risk_levels, measured_cycles)
        for action in severity_warmup:
            action()
        gc.collect()
        severity_samples = []
        for action in severity_calls:
            started = time.perf_counter_ns()
            action()
            severity_samples.append(time.perf_counter_ns() - started)
        append_raw(
            raw_rows,
            "end_to_end_single",
            name,
            "severity_classification",
            severity_samples,
            1,
            "held_out_test",
            measured_ids,
        )
        single[name]["severity_classification"] = summarise(severity_samples)

        result_inputs = list(zip(prepared, labels_scores, risks, levels))

        def prepare_one(item, detector=name):
            frame, (labels, scores), risk, level = item
            return build_results(frame, labels, scores, risk, level, detector)

        result_warmup = rotating_closures(result_inputs, prepare_one, 1)
        result_calls = rotating_closures(result_inputs, prepare_one, measured_cycles)
        for action in result_warmup:
            action()
        gc.collect()
        result_samples = []
        for action in result_calls:
            started = time.perf_counter_ns()
            action()
            result_samples.append(time.perf_counter_ns() - started)
        append_raw(
            raw_rows,
            "end_to_end_single",
            name,
            "result_preparation",
            result_samples,
            1,
            "held_out_test",
            measured_ids,
        )
        single[name]["result_preparation"] = summarise(result_samples)

        upload_samples_calls = rotating_closures(
            frames,
            lambda raw, detector=name, model=model: combined_upload(detector, model, raw),
            measured_cycles,
        )
        upload_warmup = rotating_closures(
            frames,
            lambda raw, detector=name, model=model: combined_upload(detector, model, raw),
            1,
        )
        for action in upload_warmup:
            action()
        gc.collect()
        upload_samples = []
        for action in upload_samples_calls:
            started = time.perf_counter_ns()
            action()
            upload_samples.append(time.perf_counter_ns() - started)
        append_raw(raw_rows, "end_to_end_single", name, "combined_upload_path", upload_samples, 1, "held_out_test", measured_ids)
        single[name]["combined_upload_path"] = summarise(upload_samples)

        memory_calls = rotating_closures(
            frames,
            lambda raw, detector=name, model=model: combined_in_memory(detector, model, raw),
            measured_cycles,
        )
        memory_warmup = rotating_closures(
            frames,
            lambda raw, detector=name, model=model: combined_in_memory(detector, model, raw),
            1,
        )
        for action in memory_warmup:
            action()
        gc.collect()
        memory_samples = []
        for action in memory_calls:
            started = time.perf_counter_ns()
            action()
            memory_samples.append(time.perf_counter_ns() - started)
        append_raw(
            raw_rows,
            "end_to_end_single",
            name,
            "combined_in_memory_path",
            memory_samples,
            1,
            "held_out_test",
            measured_ids,
        )
        single[name]["combined_in_memory_path"] = summarise(memory_samples)

    for size in BATCH_SIZES:
        batch = inputs["batches"][size]
        frame = batch["frame"]
        source = batch["data_source"]
        log(f"  end-to-end batch {size}")
        for name in DETECTORS:
            model = models.get(name)
            if name == RULE_NAME:
                validated = prepare_rule(frame)
                labels, scores = infer_rule(validated)
                stage_actions = {
                    "validation_and_preparation": lambda current=frame: prepare_rule(current),
                    "inference": lambda current=validated: infer_rule(current),
                }
            else:
                validated, features = prepare_ml(frame)
                labels, scores = infer_model(model, features)
                stage_actions = {
                    "validation_and_preparation": lambda current=frame: prepare_ml(current),
                    "inference": lambda current=features, model=model: infer_model(model, current),
                }
            risk = calculate_iam_risk(validated)
            levels = risk_levels(risk)
            stage_actions["risk_score"] = lambda current=validated: calculate_iam_risk(current)
            stage_actions["severity_classification"] = lambda current=risk: risk_levels(current)
            stage_actions["result_preparation"] = lambda labels=labels, scores=scores, risk=risk, levels=levels, validated=validated, detector=name: build_results(
                validated, labels, scores, risk, levels, detector
            )
            stage_actions["combined_upload_path"] = lambda current=frame, detector=name, model=model: combined_upload(detector, model, current)
            stage_actions["combined_in_memory_path"] = lambda current=frame, detector=name, model=model: combined_in_memory(detector, model, current)
            batched[name][size] = {"data_source": source}
            for stage, action in stage_actions.items():
                samples = time_repeated(action, BATCH_REPEATS, WARMUP_REPEATS)
                append_raw(raw_rows, "end_to_end_batch", name, stage, samples, size, source)
                batched[name][size][stage] = with_throughput(summarise(samples), size)
    return {"single": single, "batch": batched}


def verify_published_metrics() -> dict:
    published = pd.read_csv(PRIOR_METRICS)
    checks = []
    matched = True
    for row in published.itertuples(index=False):
        live = benchmark_model(str(row.model))
        comparison = {
            "model": str(row.model),
            "published_f1": float(row.f1_score),
            "live_f1": float(live["f1"]),
            "published_false_positives": int(row.false_positives),
            "live_false_positives": int(live["false_positive"]),
            "published_false_negatives": int(row.false_negatives),
            "live_false_negatives": int(live["false_negative"]),
        }
        ok = (
            abs(comparison["published_f1"] - comparison["live_f1"]) < 1e-12
            and comparison["published_false_positives"] == comparison["live_false_positives"]
            and comparison["published_false_negatives"] == comparison["live_false_negatives"]
            and abs(float(row.accuracy) - float(live["accuracy"])) < 1e-12
            and abs(float(row.precision) - float(live["precision"])) < 1e-12
            and abs(float(row.recall) - float(live["recall"])) < 1e-12
        )
        comparison["matched"] = bool(ok)
        matched = matched and ok
        checks.append(comparison)
    rule_frame = pd.read_csv(PRIOR_RULE)
    rule_row = rule_frame.loc[rule_frame["model"] == "Rule-based baseline"].iloc[0]
    test = held_out_test()
    live_rule = classification_metrics(test["label"], rule_based_detector(test))
    rule_ok = (
        abs(float(rule_row["f1"]) - live_rule["f1"]) < 1e-12
        and int(rule_row["false_positives"]) == int(live_rule["false_positive"])
        and int(rule_row["false_negatives"]) == int(live_rule["false_negative"])
        and abs(float(rule_row["accuracy"]) - live_rule["accuracy"]) < 1e-12
    )
    return {"models_matched": matched, "models": checks, "rule_matched": bool(rule_ok), "rule": {
        "published_f1": float(rule_row["f1"]),
        "live_f1": float(live_rule["f1"]),
        "published_false_positives": int(rule_row["false_positives"]),
        "live_false_positives": int(live_rule["false_positive"]),
        "published_false_negatives": int(rule_row["false_negatives"]),
        "live_false_negatives": int(live_rule["false_negative"]),
    }}


def fmt(value: float) -> str:
    magnitude = abs(float(value))
    if magnitude >= 1000:
        return f"{value:,.1f}"
    if magnitude >= 100:
        return f"{value:.2f}"
    if magnitude >= 10:
        return f"{value:.3f}"
    if magnitude >= 1:
        return f"{value:.3f}"
    return f"{value:.4f}"


def fmt_rate(value: float) -> str:
    if abs(value) >= 100:
        return f"{value:,.0f}"
    return f"{value:.2f}"


def fmt_bytes(size: int) -> str:
    if size >= 1024**2:
        return f"{size:,} bytes ({size / (1024**2):.2f} MiB)"
    if size >= 1024:
        return f"{size:,} bytes ({size / 1024:.1f} KiB)"
    return f"{size:,} bytes"


def md_table(headers: list[str], rows: list[list]) -> str:
    def clean(cell) -> str:
        return str(cell).replace("|", "/")

    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(clean(cell) for cell in row) + " |")
    return "\n".join(lines)


def intervals_separated(left: dict, right: dict) -> bool:
    left_high = left["mean_ms"] + left["std_ms"]
    left_low = left["mean_ms"] - left["std_ms"]
    right_high = right["mean_ms"] + right["std_ms"]
    right_low = right["mean_ms"] - right["std_ms"]
    return left_high < right_low or right_high < left_low


def fastest_name(stats_by_name: dict, field: str = "median_ms") -> str:
    return min(stats_by_name, key=lambda name: stats_by_name[name][field])


def apply_publication_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 9,
            "axes.labelsize": 10,
            "axes.titlesize": 11,
            "legend.fontsize": 8,
            "xtick.labelsize": 8,
            "ytick.labelsize": 8,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "figure.facecolor": "white",
            "axes.facecolor": "white",
            "savefig.facecolor": "white",
        }
    )


def finish(ax, note: str) -> None:
    ax.yaxis.grid(True, linestyle="--", linewidth=0.4, color="#b0b0b0")
    ax.set_axisbelow(True)
    ax.text(0.0, -0.22, note, transform=ax.transAxes, fontsize=7, color="#333333", va="top")


def save_figure(fig, name: str) -> None:
    fig.savefig(FIGURE_DIR / name, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def draw_figures(ctx: dict) -> dict:
    apply_publication_style()
    notes = {}
    loading = ctx["loading"]
    names = list(MODEL_NAMES)
    means = [loading[name]["mean_ms"] for name in names]
    stds = [loading[name]["std_ms"] for name in names]
    fig, ax = plt.subplots(figsize=(7.4, 4.6))
    positions = np.arange(len(names))
    ax.bar(positions, means, color=[COLOURS[name] for name in names], yerr=stds, capsize=3, ecolor="#333333", width=0.72)
    ax.set_xticks(positions, names, rotation=15, ha="right")
    ax.set_ylabel("Mean deserialisation time (ms)")
    ax.set_title("Warm-cache model loading time")
    for position, name in enumerate(names):
        size = loading[name]["file_bytes"]
        if size >= 1024**2:
            label = f"{size / (1024**2):.2f} MiB"
        elif size >= 1024:
            label = f"{size / 1024:.1f} KiB"
        else:
            label = f"{size} B"
        ax.text(position, means[position] + stds[position], label, ha="center", va="bottom", fontsize=7)
    ax.set_ylim(0, max(mean + std for mean, std in zip(means, stds)) * 1.18)
    finish(ax, "Error bars are one sample standard deviation. n = 30 after 10 warm-up loads. Not a cold start.")
    save_figure(fig, "fig01_model_loading_time.png")

    single = ctx["single"]["headline"]
    fig, ax = plt.subplots(figsize=(7.4, 4.8))
    raw = ctx["single_raw_ms"]
    data = [raw[name] for name in DETECTORS]
    box = ax.boxplot(data, tick_labels=DETECTORS, patch_artist=True, showfliers=True, medianprops={"color": "black"})
    for patch, name in zip(box["boxes"], DETECTORS):
        patch.set_facecolor(COLOURS[name])
        patch.set_alpha(0.85)
    ratio = max(single[name]["median_ms"] for name in DETECTORS) / min(single[name]["median_ms"] for name in DETECTORS)
    if ratio >= 8:
        ax.set_yscale("log")
        notes["fig02_scale"] = "logarithmic"
        ylabel = "Latency (ms, log scale)"
    else:
        notes["fig02_scale"] = "linear"
        ylabel = "Latency (ms)"
    ax.set_ylabel(ylabel)
    ax.set_title("Single-profile detection latency")
    plt.setp(ax.get_xticklabels(), rotation=15, ha="right")
    finish(ax, "100 measured calls across 20 held-out profiles, after one warm-up call per profile. Boxes show the interquartile range.")
    save_figure(fig, "fig02_single_profile_latency.png")

    batch = ctx["batch"]["headline"]
    fig, ax = plt.subplots(figsize=(7.6, 4.8))
    for name in DETECTORS:
        series = [batch[name][size]["mean_ms"] for size in BATCH_SIZES]
        errors = [batch[name][size]["std_ms"] for size in BATCH_SIZES]
        ax.errorbar(BATCH_SIZES, series, yerr=errors, marker="o", color=COLOURS[name], label=name, capsize=3, linewidth=1.4)
    plotted = [batch[name][size]["mean_ms"] for name in DETECTORS for size in BATCH_SIZES]
    if max(plotted) / min(plotted) >= 25:
        ax.set_yscale("log")
        notes["fig03_scale"] = "logarithmic"
        ylabel = "Mean batch time (ms, log scale)"
    else:
        notes["fig03_scale"] = "linear"
        ylabel = "Mean batch time (ms)"
    ax.set_xscale("log")
    ax.set_xticks(list(BATCH_SIZES), [str(size) for size in BATCH_SIZES])
    ax.set_xlabel("Batch size (profiles)")
    ax.set_ylabel(ylabel)
    ax.set_title("Batch detection time")
    ax.legend(frameon=True, edgecolor="#cccccc", loc="center left", bbox_to_anchor=(1.02, 0.5))
    finish(ax, "Points are means. Error bars are one sample standard deviation. n = 30. Sizes above 200 use the full table for timing only.")
    save_figure(fig, "fig03_batch_processing_time.png")

    fig, ax = plt.subplots(figsize=(7.6, 4.8))
    for name in DETECTORS:
        series = [batch[name][size]["profiles_per_second"] for size in BATCH_SIZES]
        ax.plot(BATCH_SIZES, series, marker="o", color=COLOURS[name], label=name, linewidth=1.4)
    ax.set_xscale("log")
    rates = [batch[name][size]["profiles_per_second"] for name in DETECTORS for size in BATCH_SIZES]
    if max(rates) / min(rates) >= 25:
        ax.set_yscale("log")
        notes["fig04_scale"] = "logarithmic"
        ylabel = "Throughput (profiles/s, log scale)"
    else:
        notes["fig04_scale"] = "linear"
        ylabel = "Throughput (profiles/s)"
    ax.set_xticks(list(BATCH_SIZES), [str(size) for size in BATCH_SIZES])
    ax.set_xlabel("Batch size (profiles)")
    ax.set_ylabel(ylabel)
    ax.set_title("Detection throughput")
    ax.legend(frameon=True, edgecolor="#cccccc", loc="center left", bbox_to_anchor=(1.02, 0.5))
    finish(ax, "Throughput is batch size divided by the mean batch time. It is not an accuracy result.")
    save_figure(fig, "fig04_throughput_by_batch_size.png")

    published = ctx["published"]
    fig, ax = plt.subplots(figsize=(7.4, 4.8))
    for name in DETECTORS:
        row = published[name]
        stats = single[name]
        marker = "*" if name == SELECTED_MODEL else "o"
        size = 160 if name == SELECTED_MODEL else 55
        ax.errorbar(
            row["f1"],
            stats["median_ms"],
            yerr=stats["std_ms"],
            fmt=marker,
            color=COLOURS[name],
            markersize=8 if marker == "o" else 12,
            capsize=3,
            label=name,
        )
        del size
    ax.set_xlabel("Held-out F1 (published result)")
    ax.set_ylabel("Median single-profile latency (ms)")
    ax.set_title("Held-out F1 and measured detection latency")
    ax.legend(frameon=True, edgecolor="#cccccc")
    finish(ax, "Random Forest is starred because training-set cross-validation F1 selected it. Error bars are the latency standard deviation.")
    save_figure(fig, "fig05_f1_versus_latency.png")

    fig, axes = plt.subplots(1, 2, figsize=(7.8, 4.4))
    for ax, title, values in (
        (axes[0], "Single profile", [single[name]["median_ms"] for name in DETECTORS]),
        (axes[1], "Held-out batch of 200", [batch[name][200]["median_ms"] for name in DETECTORS]),
    ):
        positions = np.arange(len(DETECTORS))
        ax.bar(positions, values, color=[COLOURS[name] for name in DETECTORS])
        ax.set_xticks(positions, [name.replace(" ", "\n") for name in DETECTORS])
        ax.set_title(title)
        ax.set_ylabel("Median latency (ms)")
        if max(values) / min(values) >= 8:
            ax.set_yscale("log")
            ax.set_ylabel("Median latency (ms, log scale)")
        ax.yaxis.grid(True, linestyle="--", linewidth=0.4, color="#b0b0b0")
        ax.set_axisbelow(True)
    notes["fig06_scale"] = "independent panel scales"
    fig.suptitle("Rule-based detector and machine-learning detection time", fontsize=11)
    fig.tight_layout()
    save_figure(fig, "fig06_rule_versus_ml_detection_time.png")

    risk = ctx["risk"]
    fig, axes = plt.subplots(1, 2, figsize=(7.8, 4.4))
    stage_names = (
        ("risk_score", "Risk score", "#54A24B"),
        ("severity_classification", "Severity", "#B279A2"),
        ("combined", "Combined", "#1f4e79"),
    )
    for stage, label, colour in stage_names:
        axes[0].errorbar(
            BATCH_SIZES,
            [risk[stage][size]["mean_ms"] for size in BATCH_SIZES],
            yerr=[risk[stage][size]["std_ms"] for size in BATCH_SIZES],
            marker="o",
            color=colour,
            label=label,
            capsize=3,
        )
    axes[1].plot(
        BATCH_SIZES,
        [risk["combined"][size]["profiles_per_second"] for size in BATCH_SIZES],
        marker="o",
        color="#1f4e79",
        label="Combined",
    )
    for ax, ylabel, title in (
        (axes[0], "Mean time (ms)", "Risk calculation time"),
        (axes[1], "Combined throughput (profiles/s)", "Combined risk throughput"),
    ):
        ax.set_xscale("log")
        ax.set_xticks(list(BATCH_SIZES), [str(size) for size in BATCH_SIZES])
        ax.set_xlabel("Batch size")
        ax.set_ylabel(ylabel)
        ax.set_title(title)
        ax.legend(frameon=True, edgecolor="#cccccc", fontsize=7)
        ax.yaxis.grid(True, linestyle="--", linewidth=0.4, color="#b0b0b0")
        ax.set_axisbelow(True)
    fig.tight_layout()
    save_figure(fig, "fig07_risk_calculation_performance.png")

    e2e = ctx["e2e"]["batch"]
    fig, axes = plt.subplots(1, 2, figsize=(8.0, 4.6))
    for name in DETECTORS:
        axes[0].errorbar(
            BATCH_SIZES,
            [e2e[name][size]["combined_upload_path"]["mean_ms"] for size in BATCH_SIZES],
            yerr=[e2e[name][size]["combined_upload_path"]["std_ms"] for size in BATCH_SIZES],
            marker="o",
            color=COLOURS[name],
            label=name,
            capsize=2,
            linewidth=1.2,
        )
    axes[0].set_xscale("log")
    axes[0].set_xticks(list(BATCH_SIZES), [str(size) for size in BATCH_SIZES])
    axes[0].set_xlabel("Batch size")
    axes[0].set_ylabel("Mean combined time (ms)")
    axes[0].set_title("Upload-path assessment")
    axes[0].legend(frameon=True, edgecolor="#cccccc", fontsize=6)
    axes[0].yaxis.grid(True, linestyle="--", linewidth=0.4, color="#b0b0b0")
    axes[0].set_axisbelow(True)
    bottoms = np.zeros(len(BATCH_SIZES))
    for stage in E2E_STAGES:
        heights = []
        totals = []
        for size in BATCH_SIZES:
            total = sum(e2e[SELECTED_MODEL][size][item]["mean_ms"] for item in E2E_STAGES)
            totals.append(total)
            heights.append(100.0 * e2e[SELECTED_MODEL][size][stage]["mean_ms"] / total)
        axes[1].bar(
            [str(size) for size in BATCH_SIZES],
            heights,
            bottom=bottoms,
            color=STAGE_COLOURS[stage],
            label=STAGE_LABELS[stage],
            width=0.72,
        )
        bottoms = bottoms + np.asarray(heights)
    axes[1].set_xlabel("Batch size")
    axes[1].set_ylabel("Share of summed stage means (%)")
    axes[1].set_title("Random Forest stage share")
    axes[1].legend(frameon=True, edgecolor="#cccccc", fontsize=6, loc="upper center", bbox_to_anchor=(0.5, -0.22), ncol=2)
    axes[1].set_ylim(0, 100)
    fig.suptitle("End-to-end local assessment", fontsize=11)
    fig.tight_layout()
    save_figure(fig, "fig08_end_to_end_assessment_time.png")
    notes["fig08"] = (
        "Panel A times the five-stage upload path with one timer. "
        "Panel B shows the share of separately timed stage means for Random Forest. "
        "Those stage means are not forced to sum to Panel A."
    )
    return notes


def load_published() -> dict:
    published = {}
    metrics = pd.read_csv(PRIOR_METRICS)
    for row in metrics.itertuples(index=False):
        published[str(row.model)] = {
            "accuracy": float(row.accuracy),
            "precision": float(row.precision),
            "recall": float(row.recall),
            "f1": float(row.f1_score),
            "false_positives": int(row.false_positives),
            "false_negatives": int(row.false_negatives),
            "true_positives": int(row.true_positives),
            "true_negatives": int(row.true_negatives),
        }
    rule = pd.read_csv(PRIOR_RULE)
    rule_row = rule.loc[rule["model"] == "Rule-based baseline"].iloc[0]
    published[RULE_NAME] = {
        "accuracy": float(rule_row["accuracy"]),
        "precision": float(rule_row["precision"]),
        "recall": float(rule_row["recall"]),
        "f1": float(rule_row["f1"]),
        "false_positives": int(rule_row["false_positives"]),
        "false_negatives": int(rule_row["false_negatives"]),
        "true_positives": int(rule_row["true_positives"]),
        "true_negatives": int(rule_row["true_negatives"]),
    }
    return published


def write_tables(ctx: dict) -> None:
    loading_rows = []
    for name in MODEL_NAMES:
        row = dict(ctx["loading"][name])
        loading_rows.append(row)
    pd.DataFrame(loading_rows).to_csv(OUT_DIR / "model_loading_times.csv", index=False)

    single_rows = []
    for name in DETECTORS:
        stats = ctx["single"]["headline"][name]
        single_rows.append(
            {
                "detector": name,
                "aggregation": "all_measured_calls",
                "profile_id": "",
                "stage": "pipeline_predict" if name != RULE_NAME else "rule_detect",
                **{key: stats[key] for key in ("n", "mean_ms", "median_ms", "std_ms", "min_ms", "max_ms", "p95_ms")},
            }
        )
        for profile_id, profile_stats in stats["per_profile"].items():
            single_rows.append(
                {
                    "detector": name,
                    "aggregation": "per_profile",
                    "profile_id": profile_id,
                    "stage": "pipeline_predict" if name != RULE_NAME else "rule_detect",
                    **profile_stats,
                }
            )
        for stage, stage_stats in ctx["single"]["components"].get(name, {}).items():
            single_rows.append(
                {
                    "detector": name,
                    "aggregation": "component",
                    "profile_id": "",
                    "stage": stage,
                    **stage_stats,
                }
            )
    pd.DataFrame(single_rows).to_csv(OUT_DIR / "single_profile_latency.csv", index=False)

    batch_rows = []
    for name in DETECTORS:
        for size in BATCH_SIZES:
            stats = dict(ctx["batch"]["headline"][name][size])
            batch_rows.append({"detector": name, "stage": "pipeline_predict" if name != RULE_NAME else "rule_detect", **stats})
    for name in MODEL_NAMES:
        for size in BATCH_SIZES:
            for stage, stats in ctx["batch"]["components"][name][size].items():
                batch_rows.append({"detector": name, "stage": stage, "data_source": ctx["inputs"]["batches"][size]["data_source"], **stats})
    pd.DataFrame(batch_rows).to_csv(OUT_DIR / "batch_inference_times.csv", index=False)

    throughput_rows = []
    for name in DETECTORS:
        for size in BATCH_SIZES:
            stats = ctx["batch"]["headline"][name][size]
            throughput_rows.append(
                {
                    "detector": name,
                    "batch_size": size,
                    "data_source": stats["data_source"],
                    "mean_batch_ms": stats["mean_ms"],
                    "median_batch_ms": stats["median_ms"],
                    "std_ms": stats["std_ms"],
                    "p95_ms": stats["p95_ms"],
                    "mean_ms_per_profile": stats["mean_ms_per_profile"],
                    "profiles_per_second": stats["profiles_per_second"],
                }
            )
    pd.DataFrame(throughput_rows).to_csv(OUT_DIR / "throughput_comparison.csv", index=False)

    risk_rows = []
    for stage, by_size in ctx["risk"].items():
        for size, stats in by_size.items():
            risk_rows.append({"stage": stage, "batch_size": size, **stats})
    pd.DataFrame(risk_rows).to_csv(OUT_DIR / "risk_engine_performance.csv", index=False)

    e2e_rows = []
    for name in DETECTORS:
        for stage, stats in ctx["e2e"]["single"][name].items():
            e2e_rows.append({"detector": name, "scope": "single_profile_rotation", "batch_size": 1, "data_source": "held_out_test", "stage": stage, **stats})
        for size in BATCH_SIZES:
            source = ctx["e2e"]["batch"][name][size]["data_source"]
            for stage, stats in ctx["e2e"]["batch"][name][size].items():
                if stage == "data_source":
                    continue
                e2e_rows.append({"detector": name, "scope": "batch", "batch_size": size, "data_source": source, "stage": stage, **stats})
    pd.DataFrame(e2e_rows).to_csv(OUT_DIR / "end_to_end_performance.csv", index=False)

    cv = pd.read_csv(CV_RESULTS).set_index("Model")
    comparison_rows = []
    for name in DETECTORS:
        metrics = ctx["published"][name]
        single_stats = ctx["single"]["headline"][name]
        batch_200 = ctx["batch"]["headline"][name][200]
        batch_1000 = ctx["batch"]["headline"][name][1000]
        comparison_rows.append(
            {
                "detector": name,
                "accuracy": metrics["accuracy"],
                "precision": metrics["precision"],
                "recall": metrics["recall"],
                "f1_score": metrics["f1"],
                "false_positives": metrics["false_positives"],
                "false_negatives": metrics["false_negatives"],
                "true_positives": metrics["true_positives"],
                "true_negatives": metrics["true_negatives"],
                "cv_f1": float(cv.loc[name, "CV F1"]) if name in cv.index else "",
                "cv_f1_std": float(cv.loc[name, "CV F1 Std"]) if name in cv.index else "",
                "selected_on_training_cv_f1": name == SELECTED_MODEL,
                "single_profile_mean_ms": single_stats["mean_ms"],
                "single_profile_median_ms": single_stats["median_ms"],
                "single_profile_std_ms": single_stats["std_ms"],
                "single_profile_min_ms": single_stats["min_ms"],
                "single_profile_max_ms": single_stats["max_ms"],
                "single_profile_p95_ms": single_stats["p95_ms"],
                "batch_200_mean_ms": batch_200["mean_ms"],
                "batch_200_median_ms": batch_200["median_ms"],
                "batch_200_std_ms": batch_200["std_ms"],
                "batch_200_p95_ms": batch_200["p95_ms"],
                "batch_200_mean_ms_per_profile": batch_200["mean_ms_per_profile"],
                "batch_200_profiles_per_second": batch_200["profiles_per_second"],
                "batch_1000_mean_ms": batch_1000["mean_ms"],
                "batch_1000_median_ms": batch_1000["median_ms"],
                "batch_1000_profiles_per_second": batch_1000["profiles_per_second"],
                "batch_1000_use": "computational timing only; accuracy was not calculated",
                "classification_metric_source": (
                    "research_results/final_evaluation/model_performance_comparison.csv"
                    if name != RULE_NAME
                    else "research_results/risk_evaluation/rule_based_baseline_comparison.csv"
                ),
            }
        )
    pd.DataFrame(comparison_rows).to_csv(OUT_DIR / "accuracy_efficiency_comparison.csv", index=False)
    pd.DataFrame(ctx["raw_rows"]).to_csv(OUT_DIR / "raw_benchmark_measurements.csv", index=False)


def build_report(ctx: dict) -> str:
    specs = ctx["specs"]
    loading = ctx["loading"]
    single = ctx["single"]["headline"]
    components = ctx["single"]["components"]
    batch = ctx["batch"]["headline"]
    risk = ctx["risk"]
    e2e_single = ctx["e2e"]["single"]
    e2e_batch = ctx["e2e"]["batch"]
    published = ctx["published"]
    verification = ctx["verification"]
    inputs = ctx["inputs"]
    cv = pd.read_csv(CV_RESULTS)
    notes = ctx["figure_notes"]
    fastest_single = fastest_name(single)
    fastest_batch_200 = min(DETECTORS, key=lambda name: batch[name][200]["median_ms"])
    fastest_every_batch = []
    for size in BATCH_SIZES:
        fastest_every_batch.append(min(DETECTORS, key=lambda name, size=size: batch[name][size]["median_ms"]))
    same_fastest = len(set(fastest_every_batch)) == 1
    throughput_candidates = []
    heldout_candidates = []
    for name in DETECTORS:
        for size in BATCH_SIZES:
            item = {"detector": name, "batch_size": size, **batch[name][size]}
            throughput_candidates.append(item)
            if item["data_source"] == "held_out_test":
                heldout_candidates.append(item)
    best_throughput = max(throughput_candidates, key=lambda item: item["profiles_per_second"])
    best_heldout_throughput = max(heldout_candidates, key=lambda item: item["profiles_per_second"])
    ordered_single = sorted(DETECTORS, key=lambda name: single[name]["median_ms"])
    second_single = ordered_single[1]
    separated = intervals_separated(single[ordered_single[0]], single[second_single])
    match_text = (
        "A fresh score of the four saved pipelines and the four-flag rule on the held-out partition matched the published accuracy, precision, recall, F1, false-positive and false-negative counts."
        if verification["models_matched"] and verification["rule_matched"]
        else "A fresh score did not match every published count. The tables below still cite the published files, and the mismatch is recorded in system_specifications.json."
    )
    dimm_text = "; ".join(
        f"{dimm['DeviceLocator']} {dimm['Manufacturer']} {dimm['PartNumber']} {fmt_bytes(int(dimm['CapacityBytes']))}, rated {dimm['SpeedMHz']} MHz, configured {dimm['ConfiguredClockSpeedMHz']} MHz"
        for dimm in specs["memory_modules"]
    )
    memory_rows = [
        [sample["label"], f"{sample['available_bytes']:,}", f"{sample['available_bytes'] / (1024**2):.1f}", sample["load_percent"]]
        for sample in specs["memory_samples"]
    ]
    loading_table = [
        [
            name,
            fmt_bytes(loading[name]["file_bytes"]),
            fmt(loading[name]["mean_ms"]),
            fmt(loading[name]["median_ms"]),
            fmt(loading[name]["std_ms"]),
            fmt(loading[name]["min_ms"]),
            fmt(loading[name]["max_ms"]),
            fmt(loading[name]["first_observed_in_process_ms"]),
        ]
        for name in MODEL_NAMES
    ]
    single_table = [
        [
            name,
            fmt(single[name]["mean_ms"]),
            fmt(single[name]["median_ms"]),
            fmt(single[name]["std_ms"]),
            fmt(single[name]["min_ms"]),
            fmt(single[name]["max_ms"]),
            fmt(single[name]["p95_ms"]),
        ]
        for name in DETECTORS
    ]
    component_table = []
    for name in MODEL_NAMES:
        component_table.append(
            [
                name,
                fmt(components[name]["feature_frame_preparation"]["median_ms"]),
                fmt(components[name]["preprocessor_transform"]["median_ms"]),
                fmt(components[name]["classifier_predict"]["median_ms"]),
                fmt(single[name]["median_ms"]),
            ]
        )
    scale_lines = []
    for name in DETECTORS:
        factor = batch[name][1000]["mean_ms"] / batch[name][1]["mean_ms"]
        scale_lines.append(
            f"{name} mean time at 1,000 profiles was {fmt(batch[name][1000]['mean_ms'])} ms, which is {factor:.2f} times its one-profile mean, not 1,000 times."
        )
    effectiveness = [
        [
            name,
            f"{published[name]['accuracy']:.4f}",
            f"{published[name]['precision']:.4f}",
            f"{published[name]['recall']:.4f}",
            f"{published[name]['f1']:.4f}",
            published[name]["false_positives"],
            published[name]["false_negatives"],
        ]
        for name in DETECTORS
    ]
    efficiency = [
        [
            name,
            fmt(single[name]["median_ms"]),
            fmt(single[name]["p95_ms"]),
            fmt(batch[name][200]["median_ms"]),
            fmt_rate(batch[name][200]["profiles_per_second"]),
            fmt_rate(batch[name][1000]["profiles_per_second"]),
        ]
        for name in DETECTORS
    ]
    cv_table = [
        [
            str(row["Model"]),
            f"{float(row['CV Accuracy']):.4f}",
            f"{float(row['CV Precision']):.4f}",
            f"{float(row['CV Recall']):.4f}",
            f"{float(row['CV F1']):.4f}",
            f"{float(row['CV F1 Std']):.4f}",
        ]
        for _, row in cv.iterrows()
    ]
    risk_table = []
    for size in BATCH_SIZES:
        risk_table.append(
            [
                size,
                "Held-out" if size <= HELD_OUT_BATCH_LIMIT else "Full table, timing only",
                fmt(risk["risk_score"][size]["median_ms"]),
                fmt(risk["severity_classification"][size]["median_ms"]),
                fmt(risk["combined"][size]["median_ms"]),
                fmt(risk["combined"][size]["p95_ms"]),
                fmt(risk["combined"][size]["mean_ms_per_profile"]),
                fmt_rate(risk["combined"][size]["profiles_per_second"]),
            ]
        )
    e2e_single_table = [
        [
            name,
            fmt(e2e_single[name]["combined_upload_path"]["median_ms"]),
            fmt(e2e_single[name]["combined_upload_path"]["p95_ms"]),
            fmt(e2e_single[name]["combined_in_memory_path"]["median_ms"]),
            fmt(e2e_single[name]["combined_in_memory_path"]["p95_ms"]),
        ]
        for name in DETECTORS
    ]
    rf_stage_rows = []
    for size in (1, 200, 1000):
        row = [size, "Held-out" if size <= HELD_OUT_BATCH_LIMIT else "Full table, timing only"]
        for stage in E2E_STAGES:
            row.append(fmt(e2e_batch[SELECTED_MODEL][size][stage]["mean_ms"]))
        row.append(fmt(e2e_batch[SELECTED_MODEL][size]["combined_upload_path"]["mean_ms"]))
        row.append(fmt(e2e_batch[SELECTED_MODEL][size]["combined_in_memory_path"]["mean_ms"]))
        rf_stage_rows.append(row)
    dominant_stage = max(E2E_STAGES, key=lambda stage: e2e_batch[SELECTED_MODEL][200][stage]["mean_ms"])
    hash_before = ctx["hash_comparison"]
    manifest = ctx["manifest_differences"]
    critical_names = [
        "01_IAM_Data_Exploration.ipynb",
        "01_iam_dataset.json",
        "02_iam_dataset.csv",
        "03_dataset_summary.json",
        "models/logistic_regression.joblib",
        "models/decision_tree.joblib",
        "models/random_forest.joblib",
        "models/gradient_boosting.joblib",
        "models/feature_columns.joblib",
        "src/risk_engine.py",
    ]
    manifest_by_path = {item["relative_path"]: item["status"] for item in manifest}
    critical_lines = []
    for relative in critical_names:
        status = manifest_by_path.get(relative, "matches stored manifest")
        critical_lines.append(f"- `{relative}`: {status}.")
    changed_text = (
        "No protected file changed between the hash taken before the timings and the hash taken after the timings."
        if hash_before["identical"]
        else "Protected files changed during the timings: " + ", ".join(hash_before["changed_paths"]) + "."
    )
    fastest_batch_sentence = (
        f"{fastest_every_batch[0]} had the lowest median batch time at every batch size."
        if same_fastest
        else "The lowest median batch time was "
        + ", ".join(f"{size}: {name}" for size, name in zip(BATCH_SIZES, fastest_every_batch))
        + "."
    )
    separation_sentence = (
        f"The mean plus or minus one sample standard deviation for {ordered_single[0]} and {second_single} did not overlap on this run. That observation describes the spreads on this run. It is not a hypothesis test and it is not a claim of statistical significance."
        if separated
        else f"The mean plus or minus one sample standard deviation for {ordered_single[0]} and {second_single} overlapped on this run. Overlap is a description of the spreads, not a hypothesis test and not a claim about statistical significance."
    )
    rule_ratio = single[SELECTED_MODEL]["median_ms"] / single[RULE_NAME]["median_ms"]
    parts = []
    parts.append("# Detection-time and computational performance evaluation")
    parts.append("")
    parts.append("## 1. Introduction")
    parts.append("")
    parts.append("The dissertation proposal included detection time among the evaluation metrics for automated identification of IAM misconfigurations. The machine-learning models, the held-out comparison, the heuristic risk score, and the local Streamlit application were already complete before this experiment. This study measures how long those existing artefacts take to load and to score profiles on the computer that ran the benchmark. It does not train a new model and it does not replace the earlier accuracy results.")
    parts.append("")
    parts.append("Detection time is operationalised here as local elapsed time. For the four saved pipelines, the detection decision is `pipeline.predict()`, which is the same decision the notebook used at the default 0.50 rule. The four-flag rule is timed as the existing `rule_based_detector` call. A separate end-to-end measurement follows the application's assessment path, including the probability score, the heuristic risk score, the severity band, and the text of the contributing factors. None of these timers include a live AWS API call. A short local time is evidence about this prototype on this computer. It is not evidence about the time required to scan an AWS account.")
    parts.append("")
    parts.append("## 2. Research objective")
    parts.append("")
    parts.append("The objective is to measure, under a fixed and repeatable procedure, the loading time, single-profile decision latency, batch decision latency, throughput, heuristic risk-calculation time, and end-to-end local assessment time of Logistic Regression, Decision Tree, Random Forest, Gradient Boosting, and the existing four-flag rule. The same profiles are used for every detector. The measurements are then set beside the published held-out accuracy, precision, recall, F1, false positives, and false negatives.")
    parts.append("")
    parts.append(f"Random Forest remains the selected model because it has the highest training-set cross-validation F1 in `results/four_model_cv_comparison.csv`. Its cross-validation F1 is {float(cv.loc[cv['Model']=='Random Forest', 'CV F1'].iloc[0]):.4f}. This experiment does not reopen that choice. Held-out F1 and the new timings are reported as observations. They are not used to nominate a different model.")
    parts.append("")
    parts.append("## 3. Experimental environment")
    parts.append("")
    parts.append(f"The processor name returned by Win32_Processor was {specs['cpu_model']}. That query reported {specs['physical_cores']} physical cores and {specs['logical_cores']} logical processors. Python's `os.cpu_count()` returned {specs['python_os_cpu_count']}. Win32_Processor MaxClockSpeed was {specs['cim_max_clock_mhz']} MHz. That property is the CIM value. The benchmark did not measure the clock frequency while the timers were running.")
    parts.append("")
    parts.append(f"Win32_PhysicalMemory reported these installed modules: {dimm_text}. Their capacities sum to {specs['installed_memory_bytes']:,} bytes ({specs['installed_memory_gib']:.2f} GiB, using 1 GiB = 1,024^3 bytes). Win32_ComputerSystem.TotalPhysicalMemory, the memory visible to the operating system, was {specs['os_visible_memory_bytes_cim']:,} bytes. At the same stage, GlobalMemoryStatusEx reported {specs['os_visible_memory_bytes_global_memory_status']:,} bytes total. Available memory during the run is the GlobalMemoryStatusEx available-byte sample below. These are point samples taken between phases, not inside a timed call, and they are not a continuous memory trace.")
    parts.append("")
    parts.append(md_table(["Sample", "Available bytes", "Available MiB", "Load percent"], memory_rows))
    parts.append("")
    parts.append(f"The operating system was {specs['operating_system_caption']}, version {specs['operating_system_version']}, {specs['operating_system_architecture']}. `platform.platform()` returned `{specs['platform_platform']}`. Python was {specs['python_version']}. Package versions were scikit-learn {specs['packages']['scikit-learn']}, pandas {specs['packages']['pandas']}, NumPy {specs['packages']['numpy']}, joblib {specs['packages']['joblib']}, Matplotlib {specs['packages']['matplotlib']}, and Streamlit {specs['packages']['streamlit']}. The published evaluation recorded scikit-learn 1.9.1. The version in this process {'matches' if specs['packages']['scikit-learn'] == '1.9.1' else 'does not match'} that record.")
    parts.append("")
    parts.append("Saved pipeline sizes, from the file system metadata, were " + "; ".join(f"{row['model']} {fmt_bytes(row['bytes'])}" for row in specs["model_files"]) + ".")
    parts.append("")
    parts.append(f"The monotonic timer was `time.perf_counter_ns`. Its clock information named the implementation `{specs['timer']['implementation']}`, monotonic={specs['timer']['monotonic']}, adjustable={specs['timer']['adjustable']}, and resolution {specs['timer']['resolution_seconds']} seconds. The timer measures elapsed time, so an operating-system pause is included. It is not process CPU time. Process affinity was not pinned. Garbage collection was left enabled. Numeric-library thread variables were left as found: {specs['thread_environment']}.")
    parts.append("")
    parts.append(f"The reconstructed held-out partition contained {ctx['guards']['holdout']['test_rows']} profiles and its profile-ID SHA-256 was `{ctx['guards']['holdout']['digest']}`. That digest matches the project constant. The risk-engine guard vector, scored by the live `calculate_iam_risk` function, returned 75 and the band Critical. The script did not reimplement the formula.")
    parts.append("")
    parts.append(changed_text + f" The comparison covered {hash_before['file_count']} files, including the notebook, both dataset files, the saved models, the risk engine, and the earlier research outputs. {len(manifest)} paths in the earlier protected-file manifest do not have the stored hash. Several project files were edited in later application work, before this timing study. The critical research inputs compared with that manifest were:")
    parts.append("")
    parts.extend(critical_lines)
    parts.append("")
    parts.append("The stored-hash difference for `src/risk_engine.py` is examined in `RESEARCH_INTEGRITY_VERIFICATION.md`. The file was not edited to restore the historical hash, and the scoring weights, thresholds, and cap were left as they are.")
    parts.append("")
    parts.append("## 4. Benchmark methodology")
    parts.append("")
    parts.append("The script `research_results/detection_time_evaluation/run_detection_time_evaluation.py` is the procedure. It writes this directory and does not overwrite the notebook, the datasets, the model files, the earlier result tables, or the risk engine. Console printing, figure drawing, and CSV writing happen outside the timed sections. scikit-learn user warnings and pandas future warnings were filtered so a warning could not print during a timed call.")
    parts.append("")
    parts.append("Model loading was measured with `joblib.load` on each saved pipeline. Before those calls, the integrity hash read every model file in full. The operating-system file cache was not flushed. The largest model file is under 4 MiB and the machine has the installed memory reported above, so those pages are expected to remain resident, but this experiment did not read cache-miss counters. Every loading time, including the first load inside this process, is therefore reported as warm-cache deserialisation. It is not a cold-start measurement and it is not a reboot measurement. Ten loads were then discarded and 30 loads were summarised. Each loaded object was deleted after its own timer stopped. Loading time is not added to inference latency. Inference used one later load that stayed in memory.")
    parts.append("")
    parts.append(f"Single-profile detection used {SINGLE_PROFILE_COUNT} held-out profiles drawn with `random_state={RANDOM_SEED}` and stratified by the synthetic label. The draw contained {inputs['n_negative']} compliant profiles and {inputs['n_positive']} misconfigured profiles, then sorted them by `profile_id`. Their ID digest is `{inputs['chosen_digest']}`. The profile IDs were {', '.join(inputs['chosen_ids'])}. Each detector received that same sequence. The warm-up was one call on each of the 20 profiles, which is more than the required 10 warm-up runs, so every selected profile had been scored once before measurement. The measured series was 100 calls: five passes over the same 20 profiles. Repeating one profile 100 times was deliberately avoided.")
    parts.append("")
    parts.append("The single-profile and batch detection timers call `pipeline.predict()` for a saved model and `rule_based_detector()` for the rule. Column selection, the fitted preprocessor, and the classifier step were also timed in separate loops. Those component times are not subtracted from `pipeline.predict()`, and they are not expected to add up to it, because each loop includes its own call overhead and cache state. The application's stored probability is not part of this detection timer. `predict_proba` is included in the end-to-end inference stage, because `assess_profiles` stores a score as well as a label.")
    parts.append("")
    parts.append("Batch sizes were 1, 10, 50, 100, 200, 500, and 1,000. For sizes up to 200, the rows are the `profile_id` sorted prefix of the held-out partition. Size 200 is the whole held-out partition. Sizes 500 and 1,000 are `profile_id` sorted prefixes of the full 1,000-row table, which includes training rows. Those two sizes are used only for computational timing. Accuracy and F1 were not calculated on them, and the 500-row prefix is not an extension of the held-out 200-row prefix. Within each source, the prefixes nest. Every detector received the same rows. Each batch series discarded 10 warm-up calls and recorded 30 calls. The input frame was built before the timer started.")
    parts.append("")
    parts.append("The risk benchmark calls the existing `calculate_iam_risk` and `risk_levels` on those same batches. Score time, severity time, and the two calls together were timed separately. Weights and band edges were not edited. Building the factor sentences is not included here. That work belongs to result preparation, which is where the application attaches the explanation.")
    parts.append("")
    parts.append("End-to-end timing has two documented boundaries. The upload path, which is the headline combined time, is one timer around five steps: `validate_feature_frame` and, for a pipeline, `model_feature_frame`; pipeline `predict_proba` plus `predict`, or the rule; `calculate_iam_risk`; `risk_levels`; and assembly of the assessment table, including `factor_summary`. The in-memory path omits the validator. That is the closer description of the scanner page when it scores a profile that is already in the project table. The project CSV was read before any timed section. The CSV text parser and the upload byte-limit checks were not inside the timer. Raw IAM JSON was not parsed. The current scoring path consumes the flattened feature table, so JSON feature extraction was not benchmarked and is not claimed as part of these times. No AWS API was called.")
    parts.append("")
    parts.append("Summary statistics use the sample standard deviation with one degree of freedom. The 95th percentile uses NumPy's linear percentile method. Throughput is the batch size divided by the mean elapsed seconds. Average time per profile is the mean batch time divided by the batch size. Figures were drawn after the timers, at 300 DPI, from these measurements.")
    parts.append("")
    parts.append("## 5. Model loading results")
    parts.append("")
    parts.append("The loading figures below are warm-cache deserialisation times. They stay separate from detection latency.")
    parts.append("")
    parts.append(md_table(["Model", "File size", "Mean (ms)", "Median (ms)", "SD (ms)", "Min (ms)", "Max (ms)", "First observed (ms)"], loading_table))
    parts.append("")
    parts.append("figures/fig01_model_loading_time.png")
    parts.append("")
    fastest_load = min(MODEL_NAMES, key=lambda name: loading[name]["median_ms"])
    slowest_load = max(MODEL_NAMES, key=lambda name: loading[name]["median_ms"])
    parts.append(f"{fastest_load} had the lowest median deserialisation time, {fmt(loading[fastest_load]['median_ms'])} ms, and {slowest_load} had the highest, {fmt(loading[slowest_load]['median_ms'])} ms. The first in-process observation is reported beside the 30-call summary and is still a warm-cache observation, because the file had already been read by the integrity hash. Loading a Random Forest of {fmt_bytes(loading['Random Forest']['file_bytes'])} is a different cost from loading Logistic Regression at {fmt_bytes(loading['Logistic Regression']['file_bytes'])}. An analyst who opens the dashboard pays this cost when the process first constructs the pipeline, not on every subsequent profile in that process.")
    parts.append("")
    parts.append("## 6. Single-profile inference results")
    parts.append("")
    parts.append("Each value summarises 100 measured decision calls spread across the same 20 held-out profiles. The machine-learning rows are `pipeline.predict()`. The rule row is the four-flag detector.")
    parts.append("")
    parts.append(md_table(["Detector", "Mean (ms)", "Median (ms)", "SD (ms)", "Min (ms)", "Max (ms)", "P95 (ms)"], single_table))
    parts.append("")
    parts.append("figures/fig02_single_profile_latency.png")
    parts.append("")
    parts.append(f"Figure 2 uses a {notes['fig02_scale']} axis. {fastest_single} had the lowest median single-profile decision time, {fmt(single[fastest_single]['median_ms'])} ms. {ordered_single[-1]} had the highest median, {fmt(single[ordered_single[-1]]['median_ms'])} ms. {separation_sentence} The spread includes both repeat-to-repeat noise and differences among the 20 profiles. Per-profile summaries, with five measured calls each, are in `single_profile_latency.csv`.")
    parts.append("")
    parts.append("The component medians below were timed in separate loops. They explain where the pipeline call spends time. They are not an additive decomposition of the decision latency in the table above.")
    parts.append("")
    parts.append(md_table(["Model", "Column selection median (ms)", "Preprocessor median (ms)", "Classifier median (ms)", "pipeline.predict median (ms)"], component_table))
    parts.append("")
    parts.append("## 7. Batch processing results")
    parts.append("")
    parts.append("The headline batch time is `pipeline.predict()` or the rule. Mean, median, sample standard deviation, 95th percentile, average milliseconds per profile, and throughput are stored for every detector and size in `batch_inference_times.csv` and `throughput_comparison.csv`. The tables below give the median and the mean. Sizes 500 and 1,000 are timing-only runs on the full table.")
    parts.append("")
    for name in DETECTORS:
        parts.append(f"### {name}")
        parts.append("")
        rows = []
        for size in BATCH_SIZES:
            stats = batch[name][size]
            source = "Held-out" if stats["data_source"] == "held_out_test" else "Full table, timing only"
            rows.append(
                [
                    size,
                    source,
                    fmt(stats["mean_ms"]),
                    fmt(stats["median_ms"]),
                    fmt(stats["std_ms"]),
                    fmt(stats["p95_ms"]),
                    fmt(stats["mean_ms_per_profile"]),
                    fmt_rate(stats["profiles_per_second"]),
                ]
            )
        parts.append(md_table(["Batch", "Data", "Mean (ms)", "Median (ms)", "SD (ms)", "P95 (ms)", "ms/profile", "profiles/s"], rows))
        parts.append("")
    parts.append("figures/fig03_batch_processing_time.png")
    parts.append("")
    parts.append(f"Figure 3 uses a {notes['fig03_scale']} vertical axis and a logarithmic batch-size axis. {fastest_batch_sentence} On the full held-out partition of 200 profiles, the median decision time was " + ", ".join(f"{name} {fmt(batch[name][200]['median_ms'])} ms" for name in DETECTORS) + f". {fastest_batch_200} was fastest on that partition by median.")
    parts.append("")
    growth_factors = [batch[name][1000]["mean_ms"] / batch[name][1]["mean_ms"] for name in DETECTORS]
    if max(growth_factors) < 50:
        growth_lead = "Increasing the batch from 1 to 1,000 rows multiplied wall-clock time by far less than 1,000."
    else:
        growth_lead = "The measured change from one row to 1,000 rows was:"
    parts.append(growth_lead + " " + " ".join(scale_lines) + " Average time per profile therefore falls as the batch grows wherever that factor is below 1,000. This shape is specific to the small numeric feature table already in memory.")
    parts.append("")
    parts.append("## 8. Throughput analysis")
    parts.append("")
    parts.append("Throughput uses the mean batch time. A higher rate means more of these feature rows were scored per second of elapsed time. It does not mean more misconfigurations were found.")
    parts.append("")
    parts.append(md_table(
        ["Batch", "Data"] + DETECTORS,
        [
            [
                size,
                "Held-out" if batch["Logistic Regression"][size]["data_source"] == "held_out_test" else "Timing only",
                *[fmt_rate(batch[name][size]["profiles_per_second"]) for name in DETECTORS],
            ]
            for size in BATCH_SIZES
        ],
    ))
    parts.append("")
    parts.append("figures/fig04_throughput_by_batch_size.png")
    parts.append("")
    parts.append(f"Figure 4 uses a {notes['fig04_scale']} vertical axis. The highest throughput in the grid was {best_throughput['detector']} at batch size {best_throughput['batch_size']} ({best_throughput['data_source']}): {fmt_rate(best_throughput['profiles_per_second'])} profiles/s, from a mean batch time of {fmt(best_throughput['mean_ms'])} ms. Restricting attention to the held-out batches, the highest throughput was {best_heldout_throughput['detector']} at batch size {best_heldout_throughput['batch_size']}: {fmt_rate(best_heldout_throughput['profiles_per_second'])} profiles/s. The 1,000-row figure must not be read as held-out detection performance. No accuracy was calculated on that table.")
    parts.append("")
    parts.append("## 9. Risk engine performance")
    parts.append("")
    parts.append("The heuristic was timed with its current weights and bands. The guard vector described in the environment section confirms that the timed function is the project function. Factor sentences are excluded from this section.")
    parts.append("")
    parts.append(md_table(["Batch", "Data", "Score median (ms)", "Severity median (ms)", "Combined median (ms)", "Combined P95 (ms)", "ms/profile", "profiles/s"], risk_table))
    parts.append("")
    parts.append("figures/fig07_risk_calculation_performance.png")
    parts.append("")
    severity_smaller = all(
        risk["severity_classification"][size]["median_ms"] < risk["risk_score"][size]["median_ms"]
        for size in BATCH_SIZES
    )
    if severity_smaller:
        severity_sentence = "Severity classification, timed after the score already existed, had a lower median than score calculation at every batch size in this run."
    else:
        severity_sentence = "The score and severity medians are both in the table; neither stage was smaller at every batch size."
    parts.append(
        f"On the 200 held-out profiles, the combined risk-and-severity median was {fmt(risk['combined'][200]['median_ms'])} ms, "
        f"or {fmt_rate(risk['combined'][200]['profiles_per_second'])} profiles/s using the mean. {severity_sentence} "
        f"Random Forest's median decision time on the same 200 profiles was {fmt(batch['Random Forest'][200]['median_ms'])} ms. "
        "The score is a vectorised column calculation. It is a different quantity from the model's probability, and the band does not validate the model's label."
    )
    parts.append("")
    parts.append("## 10. End-to-end local assessment performance")
    parts.append("")
    parts.append("The upload-path timer includes validation and preparation, inference, risk score, severity, and result preparation. Inference here is the application scoring path: `predict_proba` and `predict` for a pipeline, or the four-flag rule. The in-memory path is the same sequence without `validate_feature_frame`. Result preparation builds the table the application shows, including one `factor_summary` call per row. The single-profile rows below use the same 20-profile rotation and 100 measured calls as the detection benchmark. The batch rows use 30 measured calls.")
    parts.append("")
    parts.append(md_table(["Detector", "Upload median (ms)", "Upload P95 (ms)", "In-memory median (ms)", "In-memory P95 (ms)"], e2e_single_table))
    parts.append("")
    parts.append("For Random Forest, the separately timed stage means and the independently timed combined means were:")
    parts.append("")
    parts.append(md_table(["Batch", "Data", "Validation (ms)", "Inference (ms)", "Risk (ms)", "Severity (ms)", "Results (ms)", "Upload combined (ms)", "In-memory combined (ms)"], rf_stage_rows))
    parts.append("")
    parts.append("figures/fig08_end_to_end_assessment_time.png")
    parts.append("")
    if dominant_stage == "result_preparation":
        dominant_sentence = (
            "The largest stage was result preparation, so the row-wise explanation text cost more than the classifier on that batch. "
            "The risk weights themselves were not the expensive part."
        )
    elif dominant_stage == "inference":
        dominant_sentence = (
            "The largest stage was inference, which here includes both predict_proba and predict. "
            "Validation, the risk score, severity classification, and the explanation text were each smaller."
        )
    else:
        dominant_sentence = f"The largest stage was {STAGE_LABELS[dominant_stage]}."
    parts.append(
        notes["fig08"]
        + f" At batch size 200, the largest separately timed Random Forest stage mean was {STAGE_LABELS[dominant_stage]} "
        + f"({fmt(e2e_batch[SELECTED_MODEL][200][dominant_stage]['mean_ms'])} ms). "
        + dominant_sentence
        + f" The combined upload time at 200 profiles for Random Forest was mean {fmt(e2e_batch[SELECTED_MODEL][200]['combined_upload_path']['mean_ms'])} ms "
        + f"and median {fmt(e2e_batch[SELECTED_MODEL][200]['combined_upload_path']['median_ms'])} ms. "
        + f"The in-memory combined median was {fmt(e2e_batch[SELECTED_MODEL][200]['combined_in_memory_path']['median_ms'])} ms."
    )
    parts.append("")
    parts.append("These boundaries stop at a feature table that is already in the process. They do not include reading a raw IAM policy JSON document, calling `iam:ListRoles`, `iam:GetPolicyVersion`, or `iam:SimulatePrincipalPolicy`, waiting on the network, or paging through an account. Local assessment latency and live AWS scanning latency are different measurements. Only the local measurement was made.")
    parts.append("")
    parts.append("## 11. Accuracy-efficiency trade-offs")
    parts.append("")
    parts.append("Effectiveness figures are copied from the published held-out exports. " + match_text + " The full-dataset batches were not given an accuracy or an F1.")
    parts.append("")
    parts.append(md_table(["Detector", "Accuracy", "Precision", "Recall", "F1", "FP", "FN"], effectiveness))
    parts.append("")
    parts.append("Training-set cross-validation, which is the selection evidence, was:")
    parts.append("")
    parts.append(md_table(["Model", "CV accuracy", "CV precision", "CV recall", "CV F1", "CV F1 SD"], cv_table))
    parts.append("")
    parts.append(md_table(["Detector", "Single median (ms)", "Single P95 (ms)", "Batch-200 median (ms)", "Batch-200 profiles/s", "Batch-1000 profiles/s"], efficiency))
    parts.append("")
    parts.append("figures/fig05_f1_versus_latency.png")
    parts.append("")
    parts.append("figures/fig06_rule_versus_ml_detection_time.png")
    parts.append("")
    parts.append(f"Random Forest's published held-out F1 is {published['Random Forest']['f1']:.4f}, with {published['Random Forest']['false_positives']} false positives and {published['Random Forest']['false_negatives']} false negatives. Gradient Boosting has the highest published held-out F1, {published['Gradient Boosting']['f1']:.4f}. Logistic Regression has the highest published precision, {published['Logistic Regression']['precision']:.4f}, and the decision tree has the highest published recall, {published['Decision Tree']['recall']:.4f}. The rule's published F1 is {published[RULE_NAME]['f1']:.4f}, with {published[RULE_NAME]['false_negatives']} false negatives and {published[RULE_NAME]['false_positives']} false positives. On this machine the rule's median single-profile decision was {fmt(single[RULE_NAME]['median_ms'])} ms and Random Forest's was {fmt(single['Random Forest']['median_ms'])} ms, about {rule_ratio:.2f} times the rule. The rule is the faster decision and the weaker recall. That is the trade-off. It is not a reason to replace Random Forest: the selection rule was training-set cross-validation F1, and the gap between Random Forest and Gradient Boosting on that metric is smaller than the forest's cross-validation F1 standard deviation of {float(cv.loc[cv['Model']=='Random Forest', 'CV F1 Std'].iloc[0]):.4f}. Comparing that gap with the standard deviation describes the published cross-validation figures. It is not a significance test.")
    parts.append("")
    parts.append(f"Among the four pipelines, the lowest single-profile median was {fastest_name({name: single[name] for name in MODEL_NAMES})} at {fmt(single[fastest_name({name: single[name] for name in MODEL_NAMES})]['median_ms'])} ms, and the highest was {max(MODEL_NAMES, key=lambda name: single[name]['median_ms'])} at {fmt(single[max(MODEL_NAMES, key=lambda name: single[name]['median_ms'])]['median_ms'])} ms. The absolute gaps are small beside the difference in false negatives between the rule and any of the four models. Batch throughput separates the detectors more clearly than a single click does, and it still does not overturn the cross-validation selection.")
    parts.append("")
    parts.append("## 12. Practical implications for cloud security analysts")
    parts.append("")
    parts.append(f"On this computer, every detector returned a single-profile decision with a median between {fmt(single[ordered_single[0]]['median_ms'])} ms and {fmt(single[ordered_single[-1]]['median_ms'])} ms once the features were already in a table and the pipeline was already in memory. This experiment did not measure how long an analyst spends reading a policy, and it did not test whether a person would notice the difference between these detectors. The published held-out counts do differ: the rule missed {published[RULE_NAME]['false_negatives']} of the 60 held-out misconfigurations, while the saved models missed between {min(published[name]['false_negatives'] for name in MODEL_NAMES)} and {max(published[name]['false_negatives'] for name in MODEL_NAMES)}.")
    parts.append("")
    slowest_200 = max(batch[name][200]["median_ms"] for name in DETECTORS)
    slowest_1000 = max(batch[name][1000]["median_ms"] for name in MODEL_NAMES)
    if slowest_200 < 1000:
        queue_clause = f"was under one second for every detector: the slowest median was {fmt(slowest_200)} ms."
    else:
        queue_clause = f"had a slowest median of {fmt(slowest_200)} ms."
    parts.append(
        f"A review queue the size of the held-out partition, 200 profiles, {queue_clause} "
        f"The slowest saved pipeline's median at 1,000 feature rows was {fmt(slowest_1000)} ms. "
        "That is still a local, in-memory operation. The practical constraint on a bulk local review in this prototype is not only the classifier. "
        "Result preparation builds an explanation for every row, and the rows already exist as engineered features. "
        "Authentication, pagination, policy-document download, and simulation were not timed. This experiment cannot say whether those steps would dominate a live account review."
    )
    parts.append("")
    parts.append(f"Random Forest remains a defensible local default because the training-set selection still stands and its held-out behaviour is already documented. Its median single-profile decision was {fmt(single['Random Forest']['median_ms'])} ms and its 200-profile median decision was {fmt(batch['Random Forest'][200]['median_ms'])} ms. Logistic Regression is the lightest pipeline to load and, on this run, among the fastest decisions, with perfect published precision and 11 false negatives. The rule remains useful as a transparent baseline, not as a faster substitute that finds the same misconfigurations. The risk score can reorder a queue after detection; its combined median on 200 profiles was {fmt(risk['combined'][200]['median_ms'])} ms. It does not confirm that a High or Critical band is a validated severity.")
    parts.append("")
    parts.append("## 13. Threats to validity")
    parts.append("")
    parts.append("- Hardware dependence. All figures come from one processor, one memory configuration, and one operating system. Another laptop can change every millisecond without changing a prediction.")
    parts.append("- Operating-system scheduling. The timer is elapsed time. A maximum that sits well above the median can be a preempted call, a garbage-collection pause, or another process. Affinity was not pinned and the machine was not otherwise isolated. The standard deviation is part of the result.")
    parts.append("- Caching. Model files were read by the integrity hash before deserialisation. Inference was warmed up before the measured calls, so instruction and data caches were already hot. The reported decision time is a steady-state local call, not the first click after a reboot.")
    parts.append("- Synthetic data and small inputs. Each profile is a short numeric and categorical feature row generated with the label drawn before the policy. The models are not scoring a large raw policy document. The times would not transfer to a high-dimensional or text feature pipeline.")
    parts.append("- Sample size. One hundred single-profile calls cover 20 profiles, five times each. Each batch series has 30 calls. That is enough to describe this run. It is not a multi-day or multi-machine reliability study, and the 95th percentile of 30 calls is a coarse tail estimate.")
    parts.append("- No live AWS network latency. DNS, TLS, IAM API latency, throttling, and pagination were not measured. This report does not estimate those times and does not claim that adding them would reorder the detectors.")
    parts.append("- Partition handling. Batches larger than 200 include training profiles. Their throughput is not a held-out performance claim. The single-profile set is a seeded stratified subset, not every held-out profile.")
    parts.append("- Measurement boundaries. Component loops and the combined timer were separate. Python call overhead is inside the smaller measurements. Warning filters changed logging behaviour during the run so that printing could not fall inside a timer.")
    parts.append("")
    parts.append("## 14. Limitations")
    parts.append("")
    parts.append("The study does not measure a cold start from disk. Flushing the operating-system cache was not attempted, and a flushed-cache figure would still belong to this disk and this operating system. Repeated warm loads must not be quoted as cold-start times.")
    parts.append("")
    parts.append("The study does not measure raw IAM JSON feature extraction, because that extraction is not part of the current assessment call. The models consume columns that were materialised when the synthetic dataset was built. It does not measure live AWS scanning at all. Quoting a local inference time as the time to scan a cloud account would misstate the result.")
    parts.append("")
    parts.append("The explanation text uses a Python row loop, `DataFrame.apply`. A vectorised rewrite would change the result-preparation time and was intentionally not introduced. The risk weights were not retuned. The published held-out metrics were not replaced, and Random Forest was not reselected. No paired statistical test was added, and this report does not claim a statistically significant difference between detectors. A statement that two spreads overlap or do not overlap describes this run. The percentile and the mean are descriptions of this run.")
    parts.append("")
    parts.append("Background load was not controlled beyond recording available memory between phases. A second run on the same machine will move by scheduling noise. The script is the reproduction path; the numbers in this file are the numbers from the run that wrote it.")
    parts.append("")
    parts.append("## 15. Conclusion")
    parts.append("")
    parts.append(f"On the measured machine, warm-cache loading was fastest for {fastest_load} and slowest for {slowest_load}. The fastest single-profile decision was {fastest_single}, at a median of {fmt(single[fastest_single]['median_ms'])} ms across 20 held-out profiles. The fastest held-out batch decision, at 200 profiles, was {fastest_batch_200}. The highest measured throughput was {fmt_rate(best_throughput['profiles_per_second'])} profiles/s for {best_throughput['detector']} at batch size {best_throughput['batch_size']} ({best_throughput['data_source']}). The four-flag rule is the cheapest detector and, on the published held-out test, the one with the lowest recall. The heuristic risk calculation is a small local cost beside explanation text and beside the larger ensembles. Random Forest stays the selected model on training-set cross-validation F1.")
    parts.append("")
    parts.append("These times describe local scoring of an in-memory feature table. They do not describe a complete AWS cloud scan, they do not include network latency, and they do not change the published detection metrics. The measured local times and the published false-negative counts are different quantities. This experiment did not measure policy-reading time or live collection latency, so it does not compare detector time with either activity.")
    parts.append("")
    return "\n".join(parts)


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    FIGURE_DIR.mkdir(parents=True, exist_ok=True)
    log("Collecting system specifications")
    specs = collect_specifications()
    log("Checking thresholds, risk engine, held-out partition, and CV selection")
    guards = guard_experiment()
    log("Hashing protected research files before timings")
    paths = protected_paths()
    before = hash_files(paths)
    remember_memory(specs, "after_pre_hash")
    specs["model_loading_cache"] = {
        "os_file_cache_flushed": False,
        "files_read_before_timing": True,
        "reason": (
            "The protected-file hash reads each model file before joblib.load is timed. "
            "The operating-system cache was not flushed. Loading results are warm-cache "
            "deserialisation times, including the first load in this process. They are not cold-start times."
        ),
        "cache_miss_counters_collected": False,
    }
    log("Benchmarking warm-cache model loading")
    raw_rows: list[dict] = []
    loading = benchmark_loading(raw_rows)
    models = load_resident_models()
    remember_memory(specs, "after_model_loading")
    log("Selecting reproducible profiles")
    inputs = select_inputs()
    feature_columns()
    log("Benchmarking single-profile detection")
    single = benchmark_single(models, inputs["chosen"], raw_rows)
    remember_memory(specs, "after_single_profile")
    log("Benchmarking batch detection")
    batch = benchmark_batches(models, inputs["batches"], raw_rows)
    remember_memory(specs, "after_batch")
    log("Benchmarking risk engine")
    risk = benchmark_risk(inputs["batches"], raw_rows)
    remember_memory(specs, "after_risk")
    log("Benchmarking end-to-end local assessment")
    e2e = benchmark_end_to_end(models, inputs, raw_rows)
    remember_memory(specs, "after_end_to_end")
    log("Checking published held-out metrics")
    verification = verify_published_metrics()
    log("Hashing protected research files after timings")
    after = hash_files(paths)
    comparison = compare_hashes(before, after)
    remember_memory(specs, "after_post_hash")
    published = load_published()
    single_raw_ms = {name: [] for name in DETECTORS}
    for row in raw_rows:
        if row["experiment"] == "single_profile" and row["stage"] in {"pipeline_predict", "rule_detect"}:
            single_raw_ms[row["detector"]].append(row["elapsed_ns"] / 1_000_000.0)
    for name, values in single_raw_ms.items():
        if len(values) != SINGLE_PROFILE_REPEATS:
            raise RuntimeError(f"{name} has {len(values)} single-profile measurements, expected {SINGLE_PROFILE_REPEATS}.")
    ctx = {
        "specs": specs,
        "guards": guards,
        "loading": loading,
        "single": single,
        "single_raw_ms": single_raw_ms,
        "batch": batch,
        "risk": risk,
        "e2e": e2e,
        "raw_rows": raw_rows,
        "inputs": inputs,
        "verification": verification,
        "published": published,
        "hash_comparison": comparison,
        "manifest_differences": manifest_differences(before),
    }
    log("Writing tables")
    write_tables(ctx)
    log("Drawing figures")
    ctx["figure_notes"] = draw_figures(ctx)
    log("Writing report")
    report = build_report(ctx)
    report_path = OUT_DIR / "DETECTION_TIME_EVALUATION.md"
    report_path.write_text(report, encoding="utf-8")
    post_write = hash_files(paths)
    post_comparison = compare_hashes(before, post_write)
    if post_comparison["identical"]:
        with report_path.open("a", encoding="utf-8") as handle:
            handle.write(
                "\nProtected-file hashes were checked again after these output files were written. "
                "They still matched the hashes taken before the experiment.\n"
            )
    specs["protected_hashes"] = {
        "files_hashed": comparison["file_count"],
        "before_vs_after_timings_identical": comparison["identical"],
        "changed_during_timings": comparison["changed_paths"],
        "before_vs_after_output_write_identical": post_comparison["identical"],
        "changed_during_output_write": post_comparison["changed_paths"],
        "stored_manifest_difference_count": len(ctx["manifest_differences"]),
        "stored_manifest_differences": ctx["manifest_differences"],
    }
    specs["holdout"] = guards["holdout"]
    specs["published_metric_verification"] = verification
    specs["single_profile_ids"] = inputs["chosen_ids"]
    specs["single_profile_id_sha256"] = inputs["chosen_digest"]
    specs["single_profile_class_counts"] = {"compliant": inputs["n_negative"], "misconfigured": inputs["n_positive"]}
    specs["batch_profile_id_sha256"] = {
        str(size): inputs["batches"][size]["profile_id_sha256"] for size in BATCH_SIZES
    }
    specs["batch_data_source"] = {str(size): inputs["batches"][size]["data_source"] for size in BATCH_SIZES}
    specs["figures"] = ctx["figure_notes"]
    specs["warnings_filtered"] = ["UserWarning", "FutureWarning"]
    specs["json_feature_extraction_benchmarked"] = False
    specs["live_aws_calls"] = False
    (OUT_DIR / "system_specifications.json").write_text(json.dumps(specs, indent=2), encoding="utf-8")
    log(f"Protected hashes identical after write: {post_comparison['identical']}")
    log(f"Published metrics matched: models={verification['models_matched']} rule={verification['rule_matched']}")
    if not comparison["identical"] or not post_comparison["identical"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
