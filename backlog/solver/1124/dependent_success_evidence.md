# Dependent 成功原因匯總與可驗證證據（2026-11-24）

只記錄資料與觀察，沒有修改任何程式碼。資料範圍：`experiments/*/blocker_attempts.jsonl` 全部實驗。

## 1. 總覽

- Dependent 累計 **115 次嘗試、14 次成功**（12%）。
- 成功分兩類：

| 類別 | 次數 | 可驗證 | 說明 |
|---|---|---|---|
| A. `llm_seed_generator` 階段解開（流程在 seed generator 就結束，SymCC 沒執行） | 7 | 6 次產物完整 | LLM 生成符合格式、並設定了 blocker 所需欄位值的 seed |
| B. 成功於 `symcc_generated_harness` 階段 | 7 | 2 次產物完整 | 已驗證的 2 次都是 `harness_baseline`：LLM 新 harness 的 seed 一開始就到達，`symcc_executions = 0` |
| **SymCC 翻轉**（`probe_symcc_flip`、`harness_symcc_flip`） | **0** | — | 從未出現 |

- 無法驗證的 7 次：A 類 `SetDataFormat:1675`（20260707，`summary.json` 不存在）；B 類 5 次（libtiff 1518、3027、cjson 1244、libvpx 72、762：實驗目錄只剩 `blocker_attempts.jsonl`、`events.jsonl`、`run.log`（LFS pointer））。

## 2. 成功原因（由證據歸納）

### A 類：blocker 條件由輸入檔的欄位值決定，LLM 構造出合法格式並設定該欄位
| blocker | 條件 | LLM 的設定（取自其自述與 seed 位元組） |
|---|---|---|
| toml `toml_formatter_count_inline_columns:17066` | `tbl.empty()` 要為假 | 輸入需定義至少一個 key-value；解開的 seed 是 `[[products]]\nname = "Ham…`（44 B） |
| libtiff `TIFFReadDirEntryFloatArray:2962` | `TIFF_SWAB` 旗標 | 標頭用大端 magic `MM`；seed 開頭 `4d 4d 00 2a`（388 B） |
| libtiff `TIFFFetchNormalTag:7343` | IFD 條目 tag=33723（`RICHTIFFIPTC`）且 type=4（`LONG`） | seed 內放該 tag／type 的條目（123 B） |
| libtiff `OJPEGPreDecode:721` | `sp->sos_end[s].log == 0` | `PlanarConfiguration=2` 且 `SamplesPerPixel>1`，使 `s>0`（375 B） |
| libtiff `TIFFWriteDirectoryTagIfdIfd8Array:2041` | `TIFF_BIGTIFF` 旗標 | 標頭 `II` 加版本 43（`49 49 2b 00`），228 B |
| libtiff `TIFFWriteDirectoryTagIfdIfd8Array:2051` | `p != NULL`（配置成功） | Classic TIFF 含 `EXIFIFD`／`GPSIFD` 等內部視為 `IFD8` 的 tag，`count>0`（210 B） |

- 共同特徵：**需要的條件都能直接由輸入檔欄位表達**（標頭位元組、tag／type、旗標、非空），沒有需要計算（checksum、串接比較）的條件。
- **第 1 輪就解開**：3 次（toml 17066、2962、7343）；**第 1 輪 `no_branch_signal`／`format_mismatch_seed`，第 2 輪解開**：3 次（721、2041、2051）。第 2 輪能解開，是因為該診斷會在下一輪 prompt 附上能到達 branch 的參考 seed 的 hex，LLM 據此修正格式（這是程式碼中既有的機制，見 `input_dependent_seed_generator.py` 的 `format_mismatch_seed` 處理）。
- 成本很低：seed generator 單輪 LLM 約 70–85 秒（2962、7343）；整個 solver 只有 103–216 秒。

### B 類（可驗證的 2 次）：LLM 重寫 harness 使運算元可由輸入直接控制
詳見 `1115/dependent_cases.md` §9。toml 427：原 target 用 `FuzzedDataProvider`，新 harness 直接 `toml::parse` 並取 `dt1`、`dt2`；lcms 1590：屬性名稱原本取自檔案內容前綴，新 harness 改成「長度前綴的屬性名＋檔案內容」。兩者的 native seed 都在 `baseline_already_reached` 階段就到達 blocked side。

## 3. 實際調用的證據索引

實驗目錄簡稱：`E1010 = experiments/20261010_143353_run_all_fuzzer`、`E1115 = …20261115_133355_…`、`E1116 = …20261116_192647_…`；`B` = `blockers/<blocker 目錄>`。

| blocker | `blocker_attempts.jsonl` 行 | 解開的迭代與 seed | seed generator log（行號）| 覆蓋率重新驗證 |
|---|---|---|---|---|
| toml 17066 | E1010 第 1 行 | iter_01 `F05_array_of_tables_01.toml` | `B/logs/20261010_161320_…_seedgen.log`：LLM 呼叫 1541、驗證 1600、**解開 1655** | blocked 0→3 |
| OJPEG 721 | E1115 第 3 行 | iter_02 `F01_ojpeg_separate_planes_base.tif` | `blocker_721_1ead2845893f/logs/20261115_174740_…_seedgen.log`：LLM 呼叫 1577、iter1 驗證 1734、iter2 驗證 3658、**解開 3706** | 0→4 |
| 2962 | E1116 第 35 行 | iter_01 `F01_big_endian_double_array_large.tiff` | `blocker_2962_28e612b59171/logs/20261117_092034_…_seedgen.log`：1737、1793、**1847** | 0→4 |
| 7343 | E1116 第 51 行 | iter_01 `F01_richtiffiptc_long_count1.tif` | `blocker_7343_777ae1b1cd5e/logs/20261117_185633_…_seedgen.log`：1792、1847、**1898** | 0→3 |
| 2041 | E1116 第 121 行 | iter_02 `F02_valid_bigtiff_tag_65000_multi.tiff` | `blocker_2041_e7ae833d2e68/logs/20261119_114846_…_seedgen.log`：1547、1603、3478、**3528** | 0→4 |
| 2051 | E1116 第 123 行 | iter_02 `F02_ValidTIFF_EXIFIFD_count1.tiff` | `blocker_2051_e7ae833d2e68/logs/20261119_122559_…_seedgen.log`：1553、1607、3515、**3579** | 0→12 |

- 每個案例的 `summary.json`：`B/symbolic_run/<…>/summary.json`（`solved_by = llm_seed_generator`、`stage_timings`、`observability.seedgen`）。
- 解開的 seed：`B/generator/<…>_seedgen_<時間>/iter_NN/materialized_by_generator/<family>.<副檔名>`；評估結果：同目錄 `iter_NN/evaluation.txt`（`Iteration status: solved`、`Newly reached blocked_side_line this iteration: True`）與 `representative_results.json`（`blocked_side_reached: true`）。
- LLM 自述的原因：`iter_NN/parsed.json` 的 `analysis_summary` 中以 `[0C Predicate Setter]` 開頭的項目。
- 分派的指令：`B/logs/<時間>_…_classifier.log` 中的 `Dispatching: …input_dependent_seed_generator.py …`（2962 第 14764 行、7343 第 13925 行、2041 第 5792 行、2051 第 6287 行、721 第 3333 行、17066 第 3099 行）。
- 流程自己的覆蓋率重新驗證：同一個 `blocker_attempts.jsonl` 內 `event == blocker_breakthrough_validation` 的列（欄位 `blocked_side_hit_before`／`after`、`blocked_side_newly_reached`）。

## 4. 自行重現檢查的指令（皆唯讀，不需 LLM）

```bash
cd /home/peason/projects/LLM-FuzzGen-Pearson
E=experiments/20261116_192647_run_all_fuzzer

# 1) 列出所有 Dependent 成功與其 stage / solved_by
python3 - <<'PY'
import glob, json
for f in sorted(glob.glob('experiments/*/blocker_attempts.jsonl')):
    for n, l in enumerate(open(f), 1):
        try: d = json.loads(l)
        except ValueError: continue
        if d.get('event') == 'blocker_pipeline_result' and d.get('dependency_result') == 'Input Dependent' and d.get('pipeline_success'):
            print(f.split('/')[1][:15], n, d['function_name'][:30], d['branch_line_number'], d.get('pipeline_success_stage'), d.get('solved_by'))
PY

# 2) 看某一筆完整紀錄（例：2962 在第 35 行）
sed -n '35p' $E/blocker_attempts.jsonl | python3 -m json.tool | head -60

# 3) 看解開的 seed 位元組（例：2962 的大端 magic）
xxd $(ls $E/blockers/blocker_2962_*/generator/*/iter_01/materialized_by_generator/F01_big_endian_double_array_large.tiff) | head -3

# 4) 看 log 內的解開事件（行號見上表）
sed -n '1847p' $E/blockers/blocker_2962_28e612b59171/logs/20261117_092034_blocker_2962_28e612b59171_seedgen.log

# 5) 看 LLM 自述的原因
python3 - <<'PY'
import glob, json
p = json.load(open(glob.glob('experiments/20261116_192647_run_all_fuzzer/blockers/blocker_2962_*/generator/*/iter_01/parsed.json')[0]))
print([x for x in p['analysis_summary'] if x.startswith('[0C')][0])
PY
```

需要 LLM 的重現（不建議當作例行檢查）：`scripts/replay_blocker_seed_generation.py --stage seedgen --run`。**注意**：該工具對 10-18 之後的實驗目前找不到指令（資料夾命名與 log 位置改變，見 `1115/dependent_cases.md` §10.2），要先修好或用 wrapper。

## 5. 新觀測帶來的額外發現（2041、2051）

- 這兩次的總耗時是 1828／1893 秒，但**求解只花 216／304 秒**，其餘約 **1558–1591 秒是 `context_collection_seconds`**（分類前的 GDB／CFG 上下文蒐集）。65 筆嘗試中，只有這兩筆超過 100 秒（中位數 2.1 秒），合計 0.86 小時。
- 若只看舊欄位（`pipeline_elapsed_seconds`），會誤以為這兩次成功「花了 30 分鐘求解」；新欄位（P0）才能拆開。這兩筆同屬一個函式（`TIFFWriteDirectoryTagIfdIfd8Array`），原因尚未查明（可能是該函式的 introspector／GDB 蒐集特別慢）。

## 6. 限制

- 只有 6 個 A 類與 2 個 B 類成功有完整產物；其餘 7 個靠 `blocker_attempts.jsonl` 的 `pipeline_success_stage` 分類，**原因無法驗證**。
- 「條件能由輸入欄位表達」是歸納，不是所有成功案例都逐一確認過條件的原始碼；原因欄位引用的是 LLM 自述與分類器的說明。
- 成功案例集中在 libtiff 與 toml／lcms，其他專案資料有限；且模型曾更換（`gemini-2.5-pro` 到 `gemini-3.1-pro-preview`），不同時期的成功率不可直接比較。
- seed 重新驗證使用流程自己的覆蓋率評估（OSS-Fuzz 容器內的 `-runs=1` 加 `llvm-cov`）；我沒有另外獨立重跑這些 seed。
