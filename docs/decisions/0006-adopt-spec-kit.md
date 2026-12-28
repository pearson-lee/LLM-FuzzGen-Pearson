# ADR-0006 用 Spec Kit 釐清需求

狀態：已接受（採用）；文件分工為提議　日期：2026-12-28　決定者：使用者

## 背景

需求還沒明確，先前的 `planning.md` 與 `tasks.md` 有不少是 AI 推導的。需要一個流程，先問清楚再規劃。

## 決策

- 使用 GitHub Spec Kit v1.5.1，整合對象為 Claude Code
- 先只走 `constitution → specify → clarify`，使用者確認 spec 後才進 `plan`
- 起點是使用者的[架構改版總覽](../reference/blocker_solver_overview_20261130.md)，原文不修改
- 文件分工（提議）：單一功能的需求、計畫與細部 task 放 `specs/NNN-*/`；`docs/tasks.md` 只留狀態與連結；`docs/tasks/` 之後只放 spike 與不屬於任何 spec 的工作

## 後果

- 已在副本確認：安裝只新增 `.claude/skills/speckit-*` 與 `.specify/`，沒有修改既有檔案
- 重跑 `specify init --here --force` 可能覆寫改過的檔案，要先 commit
- Codex 目前沒有安裝對應的指令，但可以直接讀 `specs/`

## 沒選的做法

- **一次跑完 plan 與 tasks**：需求未定時，只會把猜測寫成更多文件
- **安裝 assess 擴充**：它用來判斷想法值不值得投資。這裡要做重構已經決定，缺的是範圍與標準。若 S1 結果不好，再考慮使用
