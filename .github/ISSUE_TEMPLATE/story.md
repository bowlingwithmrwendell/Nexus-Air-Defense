---
name: Story
about: One sprint's work, sized in Fibonacci points (dev + test)
title: "<ID> <what it does>"
labels: story
---

**Story:** As a <role>, I need <capability> so that <outcome>.

**Parent:** Sub-feature <n.n> — <name> (Feature <n> — <name>, Epic NAD)
**Blueprint:** <sections>
**Tests:** <test IDs>
**Estimate:** Dev <n> + Test <n> → <n> pts

### Acceptance criteria
- [ ] Given <situation>, when <action>, then <result>
- [ ] Given <failure case>, then it fails closed and is logged
- [ ] Linked tests pass; no access rule loosened

**Depends on:** <issue numbers, also added as "blocked by" on the board>

**AI governance:** the PR carries the G-1 (#52) AI-use section; G-2 (#53) risks: R-<n>
**DoD:** see `Phase-3-Backlog.MD`.
