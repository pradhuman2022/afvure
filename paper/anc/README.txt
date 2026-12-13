Ancillary files for "AFVURE ... Proof by Quoted Line, and a Negative Result for Guarded Prompt Evolution".

texts/v0/   the three instruction texts as written (handbook.md, investigator.md, verifier.md)
texts/v4/   the search's best version from run 10
label-review.json   our reading of six VEX-Bench cases: three label overrides ("truth") and three explanations
marks.csv   every marking of runs 10 to 12: project, group (learn/choose/held), version (v0 = as written; in runs 11
            and 12, v0 is v4 restarted), step, round, right result, the pair's answer, points lost, safety rule broken.
            Groups of runs 10 and 11 can be read from it; run 12 had no held-back test.

VEX-Bench (github.com/steven1518/vex-bench) is under the MIT licence, Copyright (c) 2026 Jiahao Shi.

Note: the run logs printed the mean points lost per project as the held-back result. Choose scores of 0.808 and 0.841 that appear in
earlier logs for the same texts came from a different marking and group, and cannot be compared with the paper's.
