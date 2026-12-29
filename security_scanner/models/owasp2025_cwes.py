"""Published OWASP Top 10:2025 category-page CWE identifiers.

Source: OWASP Top 10 Team, https://top10.owasp.org/2025/ (CC BY 3.0).
Transcribed from each category's 'List of Mapped CWEs' on 2026-12-29.
The category-page lists total 249 unique identifiers, versus 248 in the
introduction. A03's list prints 447, whereas its overview names 477.
We preserve the published list, do not silently correct either discrepancy,
and do not treat taxonomy membership as implemented detection.
"""
CWE_GROUPS = {
    1: (22, 23, 36, 59, 61, 65, 200, 201, 219, 276, 281, 282, 283, 284, 285, 352, 359, 377, 379, 402, 424, 425, 441, 497, 538, 540, 548, 552, 566, 601, 615, 639, 668, 732, 749, 862, 863, 918, 922, 1275),
    2: (5, 11, 13, 15, 16, 260, 315, 489, 526, 547, 611, 614, 776, 942, 1004, 1174),
    3: (447, 1035, 1104, 1329, 1357, 1395),
    4: (261, 296, 319, 320, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 332, 334, 335, 336, 337, 338, 340, 342, 347, 523, 757, 759, 760, 780, 916, 1240, 1241),
    5: (20, 74, 76, 77, 78, 79, 80, 83, 86, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 103, 104, 112, 113, 114, 115, 116, 129, 159, 470, 493, 500, 564, 610, 643, 644, 917),
    6: (73, 183, 256, 266, 269, 286, 311, 312, 313, 316, 362, 382, 419, 434, 436, 444, 451, 454, 472, 501, 522, 525, 539, 598, 602, 628, 642, 646, 653, 656, 657, 676, 693, 799, 807, 841, 1021, 1022, 1125),
    7: (258, 259, 287, 288, 289, 290, 291, 293, 294, 295, 297, 298, 299, 300, 302, 303, 304, 305, 306, 307, 308, 309, 346, 350, 384, 521, 613, 620, 640, 798, 940, 941, 1390, 1391, 1392, 1393),
    8: (345, 353, 426, 427, 494, 502, 506, 509, 565, 784, 829, 830, 915, 926),
    9: (117, 221, 223, 532, 778),
    10: (209, 215, 234, 235, 248, 252, 274, 280, 369, 390, 391, 394, 396, 397, 460, 476, 478, 484, 550, 636, 703, 754, 755, 756),
}
CWE_CATEGORY = {f"CWE-{cwe}": category for category, cwes in CWE_GROUPS.items() for cwe in cwes}

# Explicit narrow candidate detectors, not comprehensive coverage of each CWE.
CWE_MODES = {
    22: ("sast",), 23: ("sast",), 36: ("sast",), 601: ("sast",), 352: ("framework-config",), 862: ("authorization",),
    200: ("dast",), 201: ("sast",), 538: ("sast",), 497: ("sast",), 749: ("sast",), 922: ("sast",), 209: ("dast",),
    219: ("sast",), 377: ("sast",), 548: ("sast",), 732: ("sast",),
    59: ("sast",), 552: ("sast",), 615: ("sast",), 379: ("sast",), 276: ("sast",),
    918: ("sast",), 1275: ("dast",), 489: ("framework-config",), 614: ("dast",),
    942: ("framework-config", "dast"), 1004: ("dast",), 611: ("sast",),
    5: ("config-files",), 11: ("config-files",), 13: ("config-files",), 15: ("sast",),
    260: ("config-files",), 315: ("sast",), 526: ("sast",),
    1357: ("dependencies",), 1395: ("osv",), 327: ("sast",), 338: ("sast",),
    347: ("sast",), 78: ("sast",), 79: ("sast", "active", "browser", "templates"),
    89: ("sast", "project-flow"), 693: ("framework-config", "dast"), 799: ("sast",),
    295: ("sast",), 613: ("sast",), 798: ("sast", "framework-config"), 502: ("sast",),
    532: ("sast",), 778: ("sast",), 636: ("sast",), 390: ("sast",),
}
