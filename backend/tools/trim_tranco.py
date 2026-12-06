"""
Keeps only the top 100,000 rows of the Tranco list (the server never looks further),
so the file in your repo and Docker image is about 2 MB instead of about 20 MB.
Run from the backend folder:   python tools/trim_tranco.py
A backup is saved as app/ml/dataset/tranco_full.csv.bak
"""
import shutil

PATH = "app/ml/dataset/tranco.csv"
shutil.copyfile(PATH, PATH.replace(".csv", "_full.csv.bak"))
kept = 0
with open(PATH, newline="") as src:
    lines = []
    for line in src:
        lines.append(line)
        kept += 1
        if kept >= 100000:
            break
with open(PATH, "w", newline="") as dst:
    dst.writelines(lines)
print(f"Kept {kept} rows in {PATH}")
