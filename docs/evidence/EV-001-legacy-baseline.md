# EV-001 舊版基準

查證日期：2026-12-26　強度：直接計算　用於：ADR-0003、D2、D3、D7、D9、D11、planning

## 出處

- `experiments/*/blocker_attempts.jsonl`：只計 `event == "blocker_pipeline_result"`，共 354 筆（8 個專案的 353 筆，加 2026-09-12 單獨執行的 1 筆）
- `experiments/*/events.jsonl`：`run_started`、`blocker_live_revalidation`
- 同一個 blocker 另有 `blocker_breakthrough_validation` 紀錄，一起算會重複

## 結論

**1. 時間主要花在 Independent 失敗。**

| 分類與結果 | 筆數 | 耗時 | 占比 | 中位數 |
| --- | ---: | ---: | ---: | ---: |
| Independent 成功 | 152 | 27.5 h | 21% | 4.7 分 |
| Independent 失敗 | 127 | 76.8 h | 59% | 21.1 分 |
| Dependent 成功 | 6 | 1.9 h | 1% | 20.9 分 |
| Dependent 失敗 | 64 | 22.8 h | 18% | 21.6 分 |
| `pipeline_error` 4、`llm_error` 1 | 5 | 0.5 h | <1% | |
| 合計 | 354 | 129.5 h | | |

**2. 158 個成功中，157 個來自 harness。** `reference_guided` 132、`dedicated_generation` 20、SymCC 用的生成 harness 5。只有 1 個來自純 seed。

**3. 成功通常很快。** 若事後套用單一 blocker 時間上限：

| 上限 | 保留的成功 | 省下 |
| ---: | ---: | ---: |
| 20 分 | 140／158 | 52.5 h |
| 30 分 | 149／158 | 37.7 h |
| 45 分 | 155／158 | 28.3 h |

**4. 進場時分支行都已執行。** 355 次 live revalidation 全部成功，分支行都已到達、blocked side 都未到達。

**5. 同一次執行內幾乎沒有重做。** 只有 3 個 blocker 重複出現，第一次都是 `pipeline_error` 或 `llm_error`。程式用 `attempted_blocker_keys` 排除已嘗試者，但只存在記憶體，不跨次執行。

**6. triage 沒有參與。** 354 筆的 triage 欄位都是空的。

**7. 使用的模型是 `gemini-2.5-pro`。** 9 次執行的 `run_started` 都是。`config/config.yaml` 的預設值則是 `gemini-2.5-flash`。

**8. 沒有 token 資料。** 紀錄中沒有任何用量欄位。

| 專案 | 成功／嘗試 | 專案 | 成功／嘗試 |
| --- | ---: | --- | ---: |
| lcms | 33／45 | cjson | 17／39 |
| zlib | 36／60 | libvpx | 16／62 |
| libtiff | 27／60 | tinyxml2 | 8／17 |
| libpcap | 10／45 | tomlplusplus | 11／25 |

## 限制

- 時間上限是事後回推，不代表改了上限後 LLM 會有相同行為
- 每次執行選到的 blocker 不同，**不能直接拿另一次執行的成功率和 158／353 比較**
- 每個 blocker 大多只跑一次，不知道重跑的變異

## 重現方式

```bash
python3 - <<'PY'
import collections, glob, json
rows = [json.loads(l) for p in glob.glob("experiments/*/blocker_attempts.jsonl") for l in open(p)]
rows = [r for r in rows if r["event"] == "blocker_pipeline_result"]
hours = collections.Counter(); count = collections.Counter()
for r in rows:
    key = (r["dependency_result"], r["attempt_result"])
    count[key] += 1; hours[key] += r["pipeline_elapsed_seconds"] / 3600
for key in count: print(*key, count[key], round(hours[key], 1))
PY
```

T0.3 完成後改用正式指令。
