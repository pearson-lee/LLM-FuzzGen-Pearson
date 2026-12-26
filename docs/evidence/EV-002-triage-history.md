# EV-002 LLM triage 的歷史表現

查證日期：2026-12-26　強度：二手，樣本小　用於：ADR-0005、第 3 輪 Gate

## 出處

- `TODO_MD/triage_final/analysis_20260614.md`：9 個 libpcap 案例重複執行 3 次
- `TODO_MD/triage_effectiveness_and_taxonomy_review_20260620.md`：lcms 實驗的 10 個 blocker
- `blocker_process/blocker_triage.py`：10 種標籤與路由表

lcms 那次的原始實驗（`20260615_235134`）不在 repo，未重算。

## 結論

**1. 判斷不穩定。** 該不該解的第一層判斷，三次分別有 4、5、5 個（共 9 個）與人工一致；完整標籤只有 2～3 個一致。3 個案例三次全錯。

**2. 錯誤有固定型態**，Gate 的 prompt 或規則要針對處理：

| 型態 | 例子 |
| --- | --- |
| 忽略外層條件 | `convert_code_r`：`slen == 0` 會跳過整個區塊，LLM 卻認為能到達 |
| 把「條件被評估」當成「分支成立」 | `pcap_parse:3594` 的行執行次數被當成 true 分支的證據 |
| 混淆內部狀態與輸入值 | `compute_local_ud`：把最佳化器內部的 atom 當成可直接控制的位移 |

**3. 填滿欄位不等於正確。** 27 次輸出都符合證據格式，錯誤的那些也是。

**4. 放行策略有價值。** lcms 的 3 個 `Inconclusive` 案例被放行後全部解開；被擋下的 3 個經人工核對都確實不可解。

**5. 成本約 25 秒一個 blocker。**

## 限制

- 9 個案例同時用來設計標籤，不能當作獨立準確率
- lcms 只有 10 個案例，擋下的只有 3 個
