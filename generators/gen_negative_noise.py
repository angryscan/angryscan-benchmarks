"""Deterministic pure-synthetic negative noise generator (>= 5 MiB payload bytes)."""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path
from typing import Any

TARGET_TOTAL_BYTES: int = 5 * 1024 * 1024 + 512 * 1024  # ~5.5 MiB headroom above 5 MiB
PER_FILE_TARGET_BYTES: int = TARGET_TOTAL_BYTES // 5

_RU_TOPICS = (
    "логистической инфраструктуры",
    "складского учёта",
    "промышленной автоматизации",
    "планирования поставок",
    "распределённых вычислений",
    "мониторинга телеметрии",
    "обслуживания оборудования",
    "модернизации конвейера",
)
_RU_ORGS = (
    "регионального распределительного центра",
    "производственного подразделения",
    "департамента эксплуатации",
    "центральной диспетчерской службы",
    "лаборатории контроля качества",
    "отдела стандартизации",
)
_RU_ACTIONS = (
    "проведена плановая инвентаризация номенклатуры и обновлены регламенты приёмки",
    "выполнено тестирование резервных каналов синхронизации каталога товаров",
    "согласованы графики отгрузки комплектующих на следующий квартал",
    "подготовлен аналитический отчёт по пропускной способности терминалов",
    "зафиксировано снижение времени отклика при пакетной обработке накладных",
    "утверждена методика оценки износа технологических узлов",
)

_EN_TOPICS = (
    "distributed telemetry pipelines",
    "warehouse inventory reconciliation",
    "container orchestration clusters",
    "regional freight scheduling",
    "storage engine compaction",
    "observability metric aggregation",
    "build cache invalidation",
    "network topology verification",
)
_EN_METRICS = (
    "throughput remained stable across all worker partitions during peak batch windows",
    "median queue latency stayed under fourteen milliseconds after index compaction",
    "scheduled maintenance completed without interrupting downstream reporting jobs",
    "replication lag returned to nominal levels following checkpoint tuning",
    "quarterly capacity forecasts were updated to reflect seasonal demand curves",
    "regression suites verified deterministic serialization across minor releases",
)

_CJK_SENTENCES = (
    "分布式存储集群在批量写入阶段保持了稳定的吞吐量，所有分片副本均完成同步校验。",
    "调度系统根据节点负载自动调整任务队列深度，确保夜间批处理作业按时完成。",
    "仓储盘点接口已完成协议升级，支持按货位与批次维度聚合库存统计报表。",
    "编译流水线在增量缓存命中后显著缩短了构建周期，静态检查全部通过。",
    "监控平台对网关延迟分位数进行了采样分析，未发现异常抖动或资源泄漏。",
    "数据归档服务按照生命周期策略将冷数据迁移至对象存储分区并校验完整性。",
)


def _payload_bytes(case: dict[str, Any]) -> int:
    if case["medium"] == "text":
        return len(case["text"].encode("utf-8"))
    return sum(len(f["name"].encode("utf-8")) + len(f["value"].encode("utf-8")) for f in case["fields"])


def _gen_ru_prose(rng: random.Random, target_bytes: int) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    acc = 0
    idx = 0
    while acc < target_bytes:
        paragraphs = []
        for p in range(4):
            topic = rng.choice(_RU_TOPICS)
            org = rng.choice(_RU_ORGS)
            act1 = rng.choice(_RU_ACTIONS)
            act2 = rng.choice(_RU_ACTIONS)
            quarter = rng.randint(1, 4)
            ver = f"v{rng.randint(1, 8)}.{rng.randint(0, 19)}.{rng.randint(0, 40)}"
            paragraphs.append(
                f"В рамках развития {topic} специалисты {org} завершили этап {idx + 1}.{p + 1}. "
                f"По итогам {quarter}-го квартала {act1}. Дополнительно {act2}, "
                f"а программный модуль регламента обновлён до редакции {ver}."
            )
        text = "\n\n".join(paragraphs)
        case = {
            "id": f"noise_ru_{idx:05d}",
            "tags": ["negative_noise", "prose_ru"],
            "medium": "text",
            "profile": "balanced",
            "text": text,
            "expected": [],
        }
        acc += _payload_bytes(case)
        cases.append(case)
        idx += 1
    return cases


def _gen_en_prose(rng: random.Random, target_bytes: int) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    acc = 0
    idx = 0
    while acc < target_bytes:
        paragraphs = []
        for p in range(4):
            topic = rng.choice(_EN_TOPICS)
            m1 = rng.choice(_EN_METRICS)
            m2 = rng.choice(_EN_METRICS)
            rev = f"r{rng.randint(10, 99)}.{rng.randint(1, 9)}"
            paragraphs.append(
                f"Engineering review #{idx + 1}-{p + 1} evaluated {topic} under synthetic load. "
                f"Observed {m1}. Furthermore, {m2} under release candidate {rev}."
            )
        text = "\n\n".join(paragraphs)
        case = {
            "id": f"noise_en_{idx:05d}",
            "tags": ["negative_noise", "prose_en"],
            "medium": "text",
            "profile": "balanced",
            "text": text,
            "expected": [],
        }
        acc += _payload_bytes(case)
        cases.append(case)
        idx += 1
    return cases


def _gen_source_code(rng: random.Random, target_bytes: int) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    acc = 0
    idx = 0
    while acc < target_bytes:
        svc = rng.choice(["billing", "catalog", "ledger", "gateway", "indexer", "worker"])
        env_var = f"{svc.upper()}_API_KEY"
        pass_var = f"{svc.upper()}_DB_PASS"
        n = rng.randint(10, 99)
        code = (
            f"// Rust config loader for {svc}_{idx}\n"
            f"pub fn load_{svc}_settings(env: &EnvMap) -> Settings {{\n"
            f"    let api_key = env.get(\"{env_var}\").cloned().unwrap_or_default();\n"
            f"    let password = config.get(\"database.{svc}.password\");\n"
            f"    Settings {{ pool_size: {n}, api_key, password }}\n"
            f"}}\n\n"
            f"# Python adapter for {svc}\n"
            f"def build_{svc}_client(config: dict) -> Client:\n"
            f"    password = config.get(\"db_password\")\n"
            f"    api_key = os.environ.get(\"{env_var}\")\n"
            f"    token = settings.fetch_runtime_token(\"{svc}_scope_{n}\")\n"
            f"    return Client(password=password, api_key=api_key, token=token)\n\n"
            f"// TypeScript options\n"
            f"export function create{svc.title()}Options(cfg: Record<string, string>) {{\n"
            f"  const password = cfg[\"{pass_var}\"] ?? process.env.{pass_var};\n"
            f"  const apiKey = cfg.getApiKey?.() ?? process.env.{env_var};\n"
            f"  return {{ service: \"{svc}\", retries: {n % 7 + 1}, password, apiKey }};\n"
            f"}}\n"
        )
        case = {
            "id": f"noise_code_{idx:05d}",
            "tags": ["negative_noise", "source_code"],
            "medium": "text",
            "profile": "balanced",
            "text": code,
            "expected": [],
        }
        acc += _payload_bytes(case)
        cases.append(case)
        idx += 1
    return cases


def _gen_http_sys_logs(rng: random.Random, target_bytes: int) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    acc = 0
    idx = 0
    methods = ("GET", "POST", "PUT", "DELETE")
    paths = ("/api/v2/catalog/items", "/api/v2/orders/summary", "/healthz", "/metrics", "/api/v2/inventory/sync")
    statuses = (200, 201, 204, 304, 400, 404, 503)
    while acc < target_bytes:
        lines = []
        for j in range(10):
            hh = (idx + j) % 24
            mm = (idx * 3 + j * 7) % 60
            ss = (idx * 5 + j * 11) % 60
            host = f"edge-node-{rng.randint(1, 32):02d}.cluster.internal"
            method = rng.choice(methods)
            path = rng.choice(paths)
            status = rng.choice(statuses)
            lat = rng.randint(2, 480)
            req_id = f"req-{idx:04x}-{j:02x}-{rng.randint(1000, 9999)}"
            lines.append(
                f"2025-02-14T{hh:02d}:{mm:02d}:{ss:02d}Z INFO {host} "
                f"method={method} path={path} status={status} latency_ms={lat} trace={req_id}"
            )
        text = "\n".join(lines)
        case = {
            "id": f"noise_logs_{idx:05d}",
            "tags": ["negative_noise", "http_logs"],
            "medium": "text",
            "profile": "balanced",
            "text": text,
            "expected": [],
        }
        acc += _payload_bytes(case)
        cases.append(case)
        idx += 1
    return cases


def _gen_tables_and_cjk(rng: random.Random, target_bytes: int) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    acc = 0
    idx = 0
    while acc < target_bytes:
        if idx % 2 == 0:
            # Financial / warehouse record with damping headers and 10-12 digit numbers / timestamps
            ts_val = str(rng.randint(1700000000, 1769999999))
            upd_val = str(rng.randint(1700000000, 1769999999))
            order_num = f"{rng.randint(1000000000, 9999999999)}"
            sku_num = f"SKU-{rng.randint(100000, 999999)}-{rng.randint(10, 99)}"
            price_val = f"{rng.randint(1200, 98000)}.50"
            sum_val = f"{rng.randint(12000, 990000)}.00"
            qty_val = str(rng.randint(10, 850))
            date_val = f"2025-0{(idx % 9) + 1}-{(idx % 28) + 1:02d}"
            fields = [
                {"name": "цена", "value": price_val},
                {"name": "сумма", "value": sum_val},
                {"name": "артикул", "value": sku_num},
                {"name": "количество", "value": qty_val},
                {"name": "дата", "value": date_val},
                {"name": "ts", "value": ts_val},
                {"name": "sku", "value": sku_num},
                {"name": "order_id", "value": order_num},
                {"name": "updated", "value": upd_val},
            ]
            case: dict[str, Any] = {
                "id": f"noise_tbl_{idx:05d}",
                "tags": ["negative_noise", "warehouse_table"],
                "medium": "record",
                "profile": "balanced",
                "fields": fields,
                "expected": [],
            }
        else:
            # CJK technical prose without PII
            paras = [
                f"技术简报 #{idx + 1}.{p + 1}：{rng.choice(_CJK_SENTENCES)}{rng.choice(_CJK_SENTENCES)}"
                f"当前服务版本 v{rng.randint(1, 6)}.{rng.randint(0, 15)}.{rng.randint(0, 50)} 指标正常。"
                for p in range(3)
            ]
            case = {
                "id": f"noise_cjk_{idx:05d}",
                "tags": ["negative_noise", "prose_cjk"],
                "medium": "text",
                "profile": "balanced",
                "text": "\n\n".join(paras),
                "expected": [],
            }
        acc += _payload_bytes(case)
        cases.append(case)
        idx += 1
    return cases


def write_negative_noise(
    out_root: Path,
    seed: int = 20250202,
    per_file_bytes: int = PER_FILE_TARGET_BYTES,
) -> dict[str, int]:
    """Generate negative_noise/*.jsonl totaling >= 5 MiB (unless overridden for small unit tests)."""
    rng = random.Random(seed)
    out_dir = out_root / "negative_noise"
    out_dir.mkdir(parents=True, exist_ok=True)

    generators = (
        ("01_prose_ru.jsonl", _gen_ru_prose),
        ("02_prose_en.jsonl", _gen_en_prose),
        ("03_source_code.jsonl", _gen_source_code),
        ("04_http_sys_logs.jsonl", _gen_http_sys_logs),
        ("05_tables_cjk.jsonl", _gen_tables_and_cjk),
    )
    stats: dict[str, int] = {}
    for fname, fn in generators:
        rows = fn(rng, per_file_bytes)
        content = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
        (out_dir / fname).write_text(content, encoding="utf-8")
        stats[fname] = sum(_payload_bytes(r) for r in rows)
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate >= 5 MiB deterministic negative noise.")
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parent.parent, help="Output root directory")
    parser.add_argument("--seed", type=int, default=20250202, help="PRNG seed")
    args = parser.parse_args()
    stats = write_negative_noise(args.out, seed=args.seed)
    total = sum(stats.values())
    print(f"Generated negative_noise under {args.out / 'negative_noise'}: total={total} bytes ({total / (1024*1024):.2f} MiB)")


if __name__ == "__main__":
    main()
