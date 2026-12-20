# Claim check

**WARNING — UNPINNED — rules not independently verified. A PASS confirms agreement with the supplied rules file only.**

Rules SHA-256 f8e4bec937ff73c706e3cadd6d9b918f577e984e52cab77e733cb77976e8be94 (UNPINNED)

## yield — PASS (UNPINNED — rules not independently verified)  
matches fixed calculation  
Reported 66.7 %  
rules_sha256 f8e4bec937ff73c706e3cadd6d9b918f577e984e52cab77e733cb77976e8be94  
events.csv SHA-256 1c35cc95e7a8050e93d19d57e56d588f19f94e474473be18fbe56cf3fbcdff73  
Expected 66.7 % using eligible, half up to 1 places.  
Exact 200/3 %. Fixed rule `{"comparison": "", "file": "events.csv", "group": "A", "places": 1, "rule": "eligible"}`  
- A 2/3 from rows [2, 3, 4], hit rows [2, 3]

## gap — MISMATCH  
value  
Reported -16.7 pp  
rules_sha256 f8e4bec937ff73c706e3cadd6d9b918f577e984e52cab77e733cb77976e8be94  
events.csv SHA-256 1c35cc95e7a8050e93d19d57e56d588f19f94e474473be18fbe56cf3fbcdff73  
Expected 16.7 pp using eligible, half up to 1 places.  
Exact 50/3 pp. Fixed rule `{"comparison": "B", "file": "events.csv", "group": "A", "places": 1, "rule": "eligible"}`  
- A 2/3 from rows [2, 3, 4], hit rows [2, 3]  
- B 1/2 from rows [6, 7], hit rows [6]

## control — REVIEW  
two methods agree at report precision  
Reported 50.0 %  
rules_sha256 f8e4bec937ff73c706e3cadd6d9b918f577e984e52cab77e733cb77976e8be94  
events.csv SHA-256 1c35cc95e7a8050e93d19d57e56d588f19f94e474473be18fbe56cf3fbcdff73  
Expected 50.0 % using all, half up to 1 places.  
Exact 50 %. Fixed rule `{"check": "eligible", "comparison": "", "file": "events.csv", "group": "B", "places": 1, "rule": "all"}`  
- B 1/2 from rows [6, 7], hit rows [6]
