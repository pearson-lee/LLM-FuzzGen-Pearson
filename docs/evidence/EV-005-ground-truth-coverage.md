# EV-005 現有標註的涵蓋範圍

查證日期：2026-12-26　強度：直接計算　用於：T0.4、T3.1

## 出處

- `ground_truth/cases/*/*/meta.json`
- `ground_truth/benchmark_results.json`、`ground_truth/README.md`
- `external/oss-fuzz/projects/<project>/` 的生成 harness，對照 EV-001 的 `target_name`

## 結論

**1. 66 個案例全部來自 Dependent 失敗。** 19 個已審、47 個待審。占時間 59% 的 Independent 失敗沒有任何標註，所以現在量不出 Gate 在主要目標上的效果。

**2. 已審案例多數不該解。** 19 個中，`include_in_solver_evaluation` 為否的有 12 個、為是的 4 個、沒填的 3 個。沒填的是：
- `libvpx_dec_build_inter_predictors_sb_738`
- `libvpx_read_uncompressed_header_2717`
- `libvpx_vpx_free_frame_buffer_138`

**3. 分類器評測還沒有代表性。** `benchmark_results.json` 只有 3 個案例，2 個正確。

**4. 歷史 harness 大多還在 git。** 354 筆中有 340 筆找得到對應的原始檔；缺的是 libvpx 10、libtiff 3、libpcap 1。**corpus 則不在 repo**，因為 `external/oss-fuzz/build` 被 gitignore。

## 限制

- `Input Independent` 不等於不可解。它只表示光改輸入無法解決，改 harness 仍可能有用
- 找得到同名 harness，不代表能重現當時的 build 環境
