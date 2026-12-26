"""Safety tests for cache clearing and folder organizing, run against a FAKE home dir.

Run from backend/:   .venv/bin/python eval/test_tidy.py
Nothing outside a temp directory is touched.
"""

import os
import sys
import tempfile
import time
from pathlib import Path

fake = Path(tempfile.mkdtemp(prefix="scanner_fakehome_")).resolve()
os.environ["HOME"] = str(fake)
os.environ["SCANNER_DB_PATH"] = str(fake / "test.db")
os.environ["SCANNER_ADMIN_PASSWORD"] = "test-only"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main  # noqa: E402

assert main.HOME == fake, "HOME override did not take effect; refusing to run against real files"
main.init_db()

MB = 1024 * 1024


def blob(path: Path, size: int = 6 * MB, age: float = 3600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    unit = str(path).encode() + b"\n"          # unique per path, so fixtures are never accidental duplicates
    path.write_bytes((unit * (size // len(unit) + 1))[:size])
    t = time.time() - age
    os.utime(path, (t, t))


def check(cond: bool, label: str) -> None:
    print(("ok    " if cond else "FAIL  ") + label)
    if not cond:
        sys.exit(1)


# ---- caches ----
caches = fake / "Library" / "Caches"
blob(caches / "com.example.big" / "data.bin")
blob(caches / "tiny" / "data.bin", size=1024)
blob(caches / "com.apple.thing" / "data.bin")          # macOS-managed: must be denied
blob(caches / "ms-playwright" / "browser.bin")         # installed browsers: must be denied
blob(caches / "Finder" / "data.bin")                   # a running app: must be locked
blob(caches / "finder-helper-extras" / "data.bin")     # shares a word with a running app: must be locked
blob(fake / ".npm" / "_npx" / "pkg.bin")
(caches / "evil_link").symlink_to(fake / "Documents")  # symlink: must be ignored
(fake / "Documents").mkdir()
blob(fake / "Documents" / "precious.txt", size=10)

plan = main.build_clean_plan(None)
labels = {it["label"]: it for it in plan["items"]}
check("com.example.big" in labels and labels["com.example.big"]["selected"], "regular app cache is proposed and pre-selected")
check("npx package cache" in labels, "npx cache is proposed")
check("com.apple.thing" not in labels and "ms-playwright" not in labels, "denied caches are never proposed")
check("tiny" not in labels and any("small caches" in s["label"] for s in plan["skipped"]), "tiny caches are rolled into a skipped note")
check("evil_link" not in labels, "symlinked cache dirs are ignored")
check(labels.get("Finder", {}).get("locked") is True and not labels["Finder"]["selected"], "running app's cache is locked and unselected")

check(labels.get("finder-helper-extras", {}).get("locked") is True, "a cache sharing a word with a running app is locked too")

view = main.plan_view(plan)
check(all("ops" not in it for it in view["items"]), "client view exposes no filesystem operations")

target = main.build_clean_plan(1 * MB)
check(sum(1 for it in target["items"] if it["selected"]) == 1, "a small free-space target selects only enough items")

# tamper: point a delete op at something that is not an allowed cache location
main.save_plan(plan)
tampered = main.load_plan(plan["id"])
tampered["items"][0]["ops"] = [{"op": "delete", "path": str(fake / "Documents")}]
res = main.apply_clean(tampered, {tampered["items"][0]["id"]})
check((fake / "Documents" / "precious.txt").exists() and res["failed"], "a tampered plan cannot delete outside allowed cache paths")

sel = {it["id"] for it in plan["items"] if it["selected"] and not it["locked"]}
res = main.apply_clean(plan, sel)
check(not (caches / "com.example.big").exists() and not (fake / ".npm" / "_npx").exists(), "selected caches were deleted")
check((caches / "com.apple.thing").exists() and (caches / "ms-playwright").exists() and (caches / "Finder").exists(), "denied and running caches survived")
check(res["can_undo"] is False and "Cleared" in res["message"], "clean result message is sensible")

# ---- organize ----
dl = fake / "Downloads"
for name in ("report.pdf", "photo.png", "bundle.zip", "notes.txt", "Screenshot 2026-01-01 at 10.00.00.png", "mystery.xyz"):
    blob(dl / name, size=100)
blob(dl / "Images" / "photo.png", size=100)       # collision with the planned move
blob(dl / "fresh.pdf", size=100, age=5)            # too new: must be skipped
blob(dl / ".hidden", size=10)
blob(dl / "movie.crdownload", size=10)
(dl / "somefolder").mkdir()

for bad, why in ((fake, "home itself"), (fake / "Library", "Library"), (fake / ".npm", "hidden folder"), (Path("/etc"), "outside home")):
    plan_b, err = main.build_organize_plan(bad, "type")
    check(plan_b is None and err, f"organize refuses {why}")

oplan, err = main.build_organize_plan(dl, "type")
check(oplan is not None, "organize plan built")
dsts = {Path(o["dst"]).relative_to(dl).as_posix() for it in oplan["items"] for o in it["ops"]}
check("Documents/report.pdf" in dsts and "Archives/bundle.zip" in dsts and "Screenshots/Screenshot 2026-01-01 at 10.00.00.png" in dsts, "files are categorized by type")
check("Images/photo (1).png" in dsts, "name collisions get a numbered suffix instead of overwriting")
skipped_text = " ".join(s["label"] for s in oplan["skipped"])
check("fresh.pdf" not in " ".join(sorted(dsts)) and "modified in the last 5 minutes" in skipped_text, "recently modified files are skipped")
check("partial downloads" in skipped_text and ".hidden" not in " ".join(sorted(dsts)), "partial downloads and hidden files are skipped")
check(any(d.endswith("mystery.xyz") for d in dsts), "unknown-extension file still gets a destination (LLM or Other)")

main.save_plan(oplan)
loaded = main.load_plan(oplan["id"])
# a file changes after the plan was made: it must not be moved
changed = dl / "notes.txt"
changed.write_bytes(b"edited after the plan was made")
all_ids = {it["id"] for it in loaded["items"]}
res = main.apply_organize(loaded, all_ids)
check(changed.exists() and any("notes.txt" in f for f in res["failed"]), "a file modified after planning is left alone")
check((dl / "Documents" / "report.pdf").exists() and not (dl / "report.pdf").exists(), "approved files were moved")
check((dl / "fresh.pdf").exists() and (dl / "somefolder").is_dir() and (dl / ".hidden").exists(), "skipped files and folders were not touched")

un = main.undo_organize(res)
check((dl / "report.pdf").exists() and (dl / "bundle.zip").exists() and not (dl / "Documents").exists() and not (dl / "Archives").exists(), "undo restores files and removes the folders it created")
check((dl / "Images" / "photo.png").exists(), "undo left the pre-existing Images folder and its file alone")

# double apply is blocked
main.save_plan(oplan)
check(main._claim_plan(oplan["id"], "proposed", "applying") and not main._claim_plan(oplan["id"], "proposed", "applying"), "a plan can only be claimed once")

# ---- old files ----
(fake / ".Trash").mkdir(exist_ok=True)
DAY = 86400
desk = fake / "Desktop"
blob(desk / "old_installer.dmg", size=3 * MB, age=100 * DAY)
blob(desk / "Screenshot 2026-01-01 at 10.00.00.png", size=200 * 1024, age=100 * DAY)
blob(desk / "extracted.zip", size=300 * 1024, age=100 * DAY)
(desk / "extracted").mkdir()
blob(desk / "new_installer.dmg", size=3 * MB, age=5 * DAY)
blob(desk / "plain_archive.zip", size=300 * 1024, age=100 * DAY)
blob(desk / "thesis.docx", size=400 * 1024, age=100 * DAY)
blob(desk / "stalled.crdownload", size=100 * 1024, age=10 * DAY)
blob(desk / "fresh.crdownload", size=100 * 1024, age=1 * DAY)
same = b"identical bytes " * 512
for name in ("report.pdf", "report (1).pdf"):
    (desk / name).write_bytes(same)
    os.utime(desk / name, (time.time() - 3 * DAY,) * 2)

cplan = main.build_cleanup_plan(caches=False, files_root=desk, age_days=60, target_bytes=None)
check(cplan is not None and all(it["group"] == "Old files" for it in cplan["items"]), "files-only plan has no cache items")
all_ops = [o for it in cplan["items"] for o in it["ops"]]
planned = {Path(o["path"]).name for o in all_ops}
check("new_installer.dmg" not in planned and "fresh.crdownload" not in planned, "files younger than the threshold are never proposed")
by_label = {it["label"]: it for it in cplan["items"]}
check(by_label["Incomplete downloads"]["selected"] and by_label["Incomplete downloads"]["count"] == 1, "stalled partial download is pre-selected (fresh one is not included)")
check(by_label["report (1).pdf"]["selected"] and "identical copy of report.pdf" in by_label["report (1).pdf"]["detail"], "exact duplicate extra copy is pre-selected, original kept")
check("report.pdf" not in planned, "the original copy of a duplicate is never proposed")
personal = [it for it in cplan["items"] if it["label"] == "thesis.docx"]
check(all(not it["selected"] for it in personal), "a personal document is never pre-selected (whatever the model said)")
noevid = [it for it in cplan["items"] if it["label"] == "plain_archive.zip"]
check(all(not it["selected"] for it in noevid), "an old archive with no sign it was extracted is never pre-selected")

main.save_plan(cplan)
loaded = main.load_plan(cplan["id"])
trash_ids = {it["id"] for it in loaded["items"] if it["label"] in ("Incomplete downloads", "report (1).pdf")}

# tamper: a trash op pointing outside the planned folder
outside = fake / "Documents" / "precious.txt"
tam = main.load_plan(cplan["id"])
for it in tam["items"]:
    if it["label"] == "Incomplete downloads":
        st = os.lstat(outside)
        it["ops"] = [{"op": "trash", "path": str(outside), "mtime": st.st_mtime, "size": st.st_size, "name": "precious.txt"}]
partial_id = next(it["id"] for it in tam["items"] if it["label"] == "Incomplete downloads")
res = main.apply_clean(tam, {partial_id})
check(outside.exists() and any("outside the planned folder" in f for f in res["failed"]), "a tampered trash op outside the folder is refused")

# a file changes after planning
(desk / "stalled.crdownload").write_bytes(b"grew after the plan")
res = main.apply_clean(loaded, trash_ids)
check((desk / "stalled.crdownload").exists() and any("changed since" in f for f in res["failed"]), "a file modified after planning is left alone")
check(not (desk / "report (1).pdf").exists() and (desk / "report.pdf").exists(), "approved duplicate went to the Trash, original stayed")
check((fake / ".Trash" / "report (1).pdf").exists() and res["can_undo"] and res["trashed"] == 1, "file is in the Trash and the result is undoable")

un = main.undo_organize(res)
check((desk / "report (1).pdf").exists() and not (fake / ".Trash" / "report (1).pdf").exists(), "undo puts trashed files back")

# ---- smarter keep/delete: usage evidence ----
import plistlib
import struct
import subprocess


def set_xattr(path: Path, name: str, data: bytes) -> None:
    subprocess.run(["xattr", "-wx", name, data.hex(), str(path)], check=True)


def mark_downloaded(path: Path, host: str = "dl.example.com", last_used_days: float = None) -> None:
    set_xattr(path, "com.apple.metadata:kMDItemWhereFroms",
              plistlib.dumps([f"https://{host}/file", f"https://{host}/"], fmt=plistlib.FMT_BINARY))
    set_xattr(path, "com.apple.quarantine", b"0083;5f000000;Safari;")
    if last_used_days is not None:
        set_xattr(path, "com.apple.lastuseddate#PS", struct.pack("<qq", int(time.time() - last_used_days * DAY), 0))


check(main._base_key("Lab 3.pdf") != main._base_key("Lab 5.pdf"), "numbered series (Lab 3 / Lab 5) are not treated as versions of each other")
check(main._base_key("Docker-4.2.dmg") == main._base_key("Docker-4.3.dmg") and main._base_key("plan_v1.docx") == main._base_key("plan_v2.docx"), "dotted and v-numbered versions are treated as versions")
probe = fake / "probe.bin"
blob(probe, size=2048)
mark_downloaded(probe, host="www.example.org", last_used_days=7)
u = main._file_usage(str(probe))
check(u["source_host"] == "example.org" and u["downloaded"] and abs((time.time() - u["last_used"]) / DAY - 7) < 0.1, "usage evidence is read from extended attributes")
bare = fake / "bare.bin"
blob(bare, size=2048)
u = main._file_usage(str(bare))
check(u["last_used"] is None and not u["downloaded"] and u["source_host"] is None, "a locally created file has no download evidence")

vault = fake / "Movies"
(fake / "Applications" / "FakeApp.app").mkdir(parents=True)
blob(vault / "FakeApp-2.1.dmg", size=2 * MB, age=100 * DAY)
mark_downloaded(vault / "FakeApp-2.1.dmg")
blob(vault / "opened_recently.dmg", size=2 * MB, age=200 * DAY)
mark_downloaded(vault / "opened_recently.dmg", last_used_days=3)
blob(vault / "plan_v1.docx", size=100 * 1024, age=100 * DAY)
mark_downloaded(vault / "plan_v1.docx")
blob(vault / "plan_v2.docx", size=100 * 1024, age=10 * DAY)
blob(vault / "wedding_photos_final.zip", size=900 * 1024, age=100 * DAY)
mark_downloaded(vault / "wedding_photos_final.zip")
blob(vault / "essay_draft.docx", size=300 * 1024, age=150 * DAY)

orig_review = main.review_old_files
main.review_old_files = lambda rows: (set(range(len(rows))), set())   # a model that calls EVERYTHING disposable
eplan = main.build_cleanup_plan(caches=False, files_root=vault, age_days=60, target_bytes=None)
main.review_old_files = orig_review
elabels = {it["label"]: it for it in eplan["items"]}
inst = elabels["FakeApp-2.1.dmg"]
check("you already have FakeApp installed" in inst["detail"] and "downloaded and never opened" in inst["detail"] and "dl.example.com" in inst["detail"], "installer shows why: app installed, never opened, source")
check(inst["selected"], "installer for an installed app is pre-selected")
check("opened_recently.dmg" not in elabels, "a file opened recently is never proposed, however old its modification date")
check("same base name exists (plan_v2.docx)" in elabels["plan_v1.docx"]["detail"] and not elabels["plan_v1.docx"]["selected"], "a superseded version is suggested but never pre-selected")
check(not elabels["wedding_photos_final.zip"]["selected"], "an archive with no sign of extraction is not pre-selected, even if the model says disposable")
check(all(not it["selected"] for it in eplan["items"] if it["label"] in ("essay_draft.docx", "plan_v1.docx", "plan_v2.docx")), "personal documents are never pre-selected, even if the model says everything is disposable")

# ---- smarter folders ----
sorted_dir = fake / "Sorted"
for name in ("OOAD Lab 3.pdf", "OOAD Lab 5.pdf", "OOAD Lab 12.zip", "OOAD Notes.docx",
             "Project Report.pdf", "Project Report (1).docx", "Project Report (2).docx",
             "Taxes 2025.pdf", "Screenshot 1.png", "Screenshot 2.png", "Screenshot 3.png",
             "Misc A.pdf", "Misc B.docx", "Misc C.zip", "zebra.xyz"):
    blob(sorted_dir / name, size=100)
blob(sorted_dir / "Taxes" / "Taxes 2024.pdf", size=100)

orig_cr, orig_cl = main.confirm_clusters, main.classify_with_llm
main.confirm_clusters = lambda cl: {i for i, (n, _f) in enumerate(cl) if n != "Misc"}   # model confirms every weak group except "Misc"
main.classify_with_llm = lambda names: {}
splan, err = main.build_organize_plan(sorted_dir, "smart")
main.confirm_clusters, main.classify_with_llm = orig_cr, orig_cl
dst_of = {Path(o["src"]).name: Path(o["dst"]).relative_to(sorted_dir).parts[0] for it in splan["items"] for o in it["ops"]}
check(dst_of["OOAD Lab 3.pdf"] == dst_of["OOAD Notes.docx"] == dst_of["OOAD Lab 12.zip"] == "OOAD", "related files are grouped into a topic folder named from their shared words")
check(dst_of["Project Report.pdf"] == dst_of["Project Report (2).docx"] == "Project Report", "the whole shared name becomes the folder name when all members share it")
check(dst_of["Taxes 2025.pdf"] == "Taxes", "a loose file joins the existing folder that matches it")
check(any(it["label"] == "Taxes/ (existing folder)" for it in splan["items"]), "merging into an existing folder is labelled as such")
check(dst_of["Screenshot 1.png"] == "Screenshots", "generic names never become topic folders")
check(dst_of["Misc A.pdf"] == "Documents" and dst_of["Misc C.zip"] == "Archives", "a weak topic folder the model does not confirm falls back to type folders")
check(dst_of["zebra.xyz"] == "Other", "unclassifiable leftovers go to Other")

main.confirm_clusters = lambda cl: set()
main.classify_with_llm = lambda names: {}
nplan, _e = main.build_organize_plan(sorted_dir, "smart")
main.confirm_clusters, main.classify_with_llm = orig_cr, orig_cl
ndst = {Path(o["src"]).name: Path(o["dst"]).relative_to(sorted_dir).parts[0] for it in nplan["items"] for o in it["ops"]}
check(ndst["Project Report.pdf"] == "Project Report", "a strong topic folder (several shared words) needs no model confirmation")
check(ndst["OOAD Lab 3.pdf"] == "Documents" and ndst["OOAD Lab 12.zip"] == "Archives", "a weak topic folder (one shared word) is dissolved when the model confirms nothing")

main.save_plan(splan)
sres = main.apply_organize(main.load_plan(splan["id"]), {it["id"] for it in splan["items"]})
check((sorted_dir / "OOAD" / "OOAD Lab 3.pdf").exists() and (sorted_dir / "Taxes" / "Taxes 2025.pdf").exists() and (sorted_dir / "Taxes" / "Taxes 2024.pdf").exists(), "smart plan applied, existing folder content kept")
main.undo_organize(sres)
check((sorted_dir / "Taxes 2025.pdf").exists() and (sorted_dir / "Taxes" / "Taxes 2024.pdf").exists() and not (sorted_dir / "OOAD").exists(), "undo removes created topic folders but keeps the user's existing one")

# ---- big type folders are split by month ----
big = fake / "BigDump"
for n, age in enumerate((20, 25, 50, 55, 90, 95, 130)):
    blob(big / f"zz{n}.pdf", size=100, age=age * DAY)   # distinct first words: no topic clusters
main.SMART_SPLIT_THRESHOLD = 3
main.confirm_clusters = lambda cl: set()
bplan, err = main.build_organize_plan(big, "smart")
main.SMART_SPLIT_THRESHOLD = 60
labels = [it["label"] for it in bplan["items"]]
check(all(l.startswith("Documents/20") for l in labels) and len(labels) >= 3, "an oversized type folder is split into month folders")
bsel = {it["id"] for it in bplan["items"]}
main.save_plan(bplan)
bres = main.apply_organize(main.load_plan(bplan["id"]), bsel)
check(bres["moved"] == 7, "nested month folders are created and files moved")
main.undo_organize(bres)
check(len(list(big.glob("*.pdf"))) == 7 and not (big / "Documents").exists(), "undo removes the nested folders it created")

# ---- user-defined groups: "all my work stuff in one place" ----
sentence = "I want all my work stuff in one place, all my games in one place, all my designs in one place"
check(main.groups_from_text(sentence) == ["Work", "Games", "Designs"], "group names are extracted from the natural-language sentence")
orig_base = main._parse_intent_base
main._parse_intent_base = lambda m: {"intent": "scan", "filename": None, "extensions": [], "folder": None, "newest": False, "target_gb": None, "organize_by": "smart", "groups": []}
pi = main.parse_intent(sentence)
main._parse_intent_base = orig_base
check(pi["intent"] == "layout" and pi["groups"] == ["Work", "Games", "Designs"], "that sentence is routed to the layout intent even if the model misreads it")

main.LAYOUT_BASE = fake / "Organized"
lay, err = main._normalize_layout({"groups": [{"name": n} for n in ("Work", "Games", "Designs")]})
check(lay and [g["destination"] for g in lay["groups"]] == ["~/Organized/Work", "~/Organized/Games", "~/Organized/Designs"], "groups get default destinations under ~/Organized")
check(all(g["description"] for g in lay["groups"]), "known group types get a default description")
for bad, why in (({"name": "X", "destination": "/etc/x"}, "outside home"), ({"name": "X", "destination": str(fake / "Library" / "x")}, "Library"),
                 ({"name": "X", "destination": str(fake / ".hidden" / "x")}, "hidden"), ({"name": "X", "destination": str(fake)}, "the home folder itself")):
    check(main._normalize_layout({"groups": [bad]})[0] is None, f"a destination in {why} is rejected")
check(main._normalize_layout({"groups": [{"name": "A"}, {"name": "a"}]})[0] is None, "duplicate group names are rejected")
check(main._normalize_layout({"groups": [{"name": "A", "destination": "~/Same"}, {"name": "B", "destination": "~/Same"}]})[0] is None, "two groups cannot share a folder")

main.save_layout(lay)
check(main.get_layout()["groups"][0]["name"] == "Work", "layout is saved and loaded")

inbox_a, inbox_b = fake / "InboxA", fake / "InboxB"
for name in ("TLauncher-2.9.jar", "scene.blend", "Q3 proposal.docx", "mystery.zip", "figma-export.png", "steam_setup.dmg", "report.pdf"):
    blob(inbox_a / name if name in ("TLauncher-2.9.jar", "scene.blend", "Q3 proposal.docx", "mystery.zip") else inbox_b / name, size=300)
mark_downloaded(inbox_a / "TLauncher-2.9.jar", host="tlauncher.org")
mark_downloaded(inbox_b / "figma-export.png", host="figma.com")
mark_downloaded(inbox_b / "steam_setup.dmg", host="steampowered.com")
mark_downloaded(inbox_b / "report.pdf", host="slack.com")

seen_by_llm: list[str] = []
def fake_llm(rows, groups):
    seen_by_llm.extend(r["name"] for r in rows)
    return {i: "Work" for i, r in enumerate(rows) if "proposal" in r["name"].lower()}
orig_llm = main._llm_group_batch
main._llm_group_batch = fake_llm
lplan, err = main.build_layout_plan([inbox_a, inbox_b], lay["groups"])
main._llm_group_batch = orig_llm
dst_group = {Path(o["src"]).name: Path(o["dst"]).parent.name for it in lplan["items"] for o in it["ops"]}
check(dst_group["TLauncher-2.9.jar"] == "Games" and dst_group["steam_setup.dmg"] == "Games", "files from game sites and launchers go to Games")
check(dst_group["scene.blend"] == "Designs" and dst_group["figma-export.png"] == "Designs", "design file types and design sites go to Designs")
check(dst_group["report.pdf"] == "Work" and dst_group["Q3 proposal.docx"] == "Work", "work-site files go to Work, and the model decides the ambiguous one")
check("mystery.zip" not in dst_group, "a file the model is unsure about is left where it is")
check("TLauncher-2.9.jar" not in seen_by_llm and "scene.blend" not in seen_by_llm, "the model is only asked about files the evidence could not settle")
check(any("from InboxA" in it["detail"] and "InboxB" in it["detail"] for it in lplan["items"]), "the plan shows which folders each group draws from")
check(any("don't clearly belong" in s["label"] for s in lplan["skipped"]), "unsorted files are reported as left in place")
check(all(str(Path(o["dst"]).parent).startswith(str(fake / "Organized")) for it in lplan["items"] for o in it["ops"]), "every destination is inside the group folders")

main.save_plan(lplan)
lres = main.apply_organize(main.load_plan(lplan["id"]), {it["id"] for it in lplan["items"]})
check((fake / "Organized" / "Games" / "TLauncher-2.9.jar").exists() and (fake / "Organized" / "Designs" / "scene.blend").exists() and (inbox_b / "report.pdf").exists() is False, "files from two folders were moved into the group folders")
check((inbox_a / "mystery.zip").exists(), "the unsorted file stayed put")
main.undo_organize(lres)
check((inbox_a / "TLauncher-2.9.jar").exists() and (inbox_b / "report.pdf").exists() and not (fake / "Organized").exists(), "undo returns everything and removes the folders it created")

# tampering: destination outside the plan's group folders / source outside the plan's source folders
main.save_plan(lplan)
tam = main.load_plan(lplan["id"])
tam["items"][0]["ops"][0]["dst"] = str(fake / "Documents" / "stolen.bin")
r1 = main.apply_organize(tam, {tam["items"][0]["id"]})
check(r1["moved"] == len(tam["items"][0]["ops"]) - 1 and not (fake / "Documents" / "stolen.bin").exists(), "a tampered destination outside the group folders is refused")
main.undo_organize(r1)
tam2 = main.load_plan(lplan["id"])
tam2["items"][0]["ops"][0]["src"] = str(fake / "Documents" / "precious.txt")
tam2["items"][0]["ops"][0]["mtime"] = os.lstat(fake / "Documents" / "precious.txt").st_mtime
tam2["items"][0]["ops"][0]["size"] = os.lstat(fake / "Documents" / "precious.txt").st_size
r2 = main.apply_organize(tam2, {tam2["items"][0]["id"]})
check((fake / "Documents" / "precious.txt").exists() and any("planned folder" in f for f in r2["failed"]), "a tampered source outside the plan's folders is refused")
main.undo_organize(r2)

# end to end through chat routing, with the model stubbed
main._llm_group_batch = fake_llm
ev = list(main.tidy_events("layout", {"groups": ["Work", "Games", "Designs"], "folder": None, "organize_by": "smart"}, [str(inbox_a)], sentence))
main._llm_group_batch = orig_llm
kinds = [e.split("\n")[0] for e in ev]
check("event: layout" in kinds and "event: plan" in kinds, "a layout request saves the layout and proposes a plan")
main.save_layout(lay)
main._llm_group_batch = fake_llm
ev2 = list(main.tidy_events("organize", {"organize_by": "smart", "folder": None}, [str(inbox_b)], "organize my inbox"))
main._llm_group_batch = orig_llm
check(any("saved layout" in e for e in ev2) and "event: plan" in [e.split("\n")[0] for e in ev2], "'organize' reuses the saved layout")
ev3 = list(main.tidy_events("organize", {"organize_by": "type", "folder": None}, [str(inbox_a)], "organize by type"))
check(not any("saved layout" in e for e in ev3), "'organize by type' still gives the generic type-based plan")
main.clear_layout()
check(main.get_layout() is None, "layout can be cleared")

# ---- rule-based moves + follow-up answers + cloud-only files ----
import types

sentence = ("okay so I want you to go through all the files with .blend and put them in a blender folder in desgins, "
            "and the png stuff around that time period, I need you to put all of that together under post_images under Design")
check(main.looks_like_move_request(sentence), "the .blend / png sentence is recognised as a move request")
check(not any(main.looks_like_move_request(m) for m in ("is invoice.pdf safe?", "find all dmg files on my desktop", "free up 3GB", "organize my downloads")), "ordinary requests are not mistaken for move rules")

model_output = {"rules": [
    {"label": "Blender", "extensions": [".blend"], "name_contains": [], "destination": "Designs/Blender", "same_period_as": -1, "modified_within_days": 0},
    {"label": "post_images", "extensions": ["PNG"], "name_contains": [], "destination": "Design/post_images", "same_period_as": 0, "modified_within_days": 0},
    {"label": "junk", "extensions": [], "destination": "X", "same_period_as": -1},
]}
rules = main._clean_rules(model_output["rules"])
check(len(rules) == 2 and rules[0]["extensions"] == ["blend"] and rules[1]["extensions"] == ["png"] and rules[1]["same_period_as"] == 0, "model output is cleaned: dots stripped, case folded, rules without extensions dropped")
check(main._clean_rules([{"label": "a", "extensions": ["x"], "destination": "../../etc/passwd"}])[0]["destination"] == ["etc", "passwd"], "path tricks in a destination are neutralised")

main.save_layout({"groups": [{"name": "Designs", "description": "", "destination": "~/Organized/Designs"}], "sources": ["downloads"]})
d1, e1 = main._resolve_destination(["Design", "post_images"])
check(not e1 and d1 == (fake / "Organized" / "Designs" / "post_images").resolve(), "'Design' (singular) resolves to the 'Designs' group folder")
main.clear_layout()
d2, e2 = main._resolve_destination(["Brand New", "Stuff"])
check(not e2 and d2 == (fake / "Organized" / "Brand New" / "Stuff").resolve(), "an unknown folder name defaults to ~/Organized/<name>")

mt = fake / "MoveTest"
T = time.time()
def put(rel, age_days, size=300):
    p = mt / rel
    blob(p, size=size, age=age_days * DAY)
put("proj1/a.blend", 10); put("proj1/textures/t1.png", 8); put("proj2/b.blend", 9)
put("pics/p_in.png", 9); put("pics/p_old.png", 90); put("pics/p_between.png", 40); put("proj3/far.blend", 120)
put("node_modules/x.blend", 10); put(".hidden/h.blend", 10); put("recent.blend", 0.001); put("other.txt", 10)
put("cloud.blend", 10, size=777)
orig_dl = main._is_dataless
main._is_dataless = lambda st: st.st_size == 777
main.save_layout({"groups": [{"name": "Designs", "description": "", "destination": "~/Organized/Designs"}], "sources": ["downloads"]})
mrules = main._clean_rules(model_output["rules"])
mplan, err = main.build_move_plan(mrules, [mt])
main.clear_layout()
main._is_dataless = orig_dl
check(mplan is not None, "a move plan is built from the rules")
mdst = {Path(o["src"]).name: Path(o["dst"]).parent.name for it in mplan["items"] for o in it["ops"]}
check(mdst.get("a.blend") == "Blender" and mdst.get("b.blend") == "Blender", ".blend files from different project folders go to Blender")
check(mdst.get("p_in.png") == "post_images" and mdst.get("t1.png") == "post_images", "pngs dated within the .blend files' period go to post_images")
check("p_old.png" not in mdst and "p_between.png" not in mdst, "a png far from every .blend is left alone, even if it falls between the earliest and latest .blend")
check("x.blend" not in mdst and "h.blend" not in mdst and "recent.blend" not in mdst and "other.txt" not in mdst, "node_modules, hidden folders, very recent files and other types are skipped")
check("cloud.blend" not in mdst and any("iCloud" in s["label"] for s in mplan["skipped"]), "cloud-only (iCloud) files are skipped and reported")
check(any("Blender files" in n or ".blend files can link" in n for n in mplan["notes"]) and any("within 3 days of a Blender file" in n for n in mplan["notes"]), "the plan warns about Blender links and explains the date window")
check(all(str(Path(o["dst"]).parent).startswith(str(fake / "Organized" / "Designs")) for it in mplan["items"] for o in it["ops"]), "all destinations are inside the Designs group folder")
check(any(it["label"].startswith("from ~/MoveTest/proj1") for it in mplan["items"]), "items are split by source folder so each can be unticked")

main.save_plan(mplan)
mres = main.apply_organize(main.load_plan(mplan["id"]), {it["id"] for it in mplan["items"]})
check((fake / "Organized" / "Designs" / "Blender" / "a.blend").exists() and (fake / "Organized" / "Designs" / "post_images" / "p_in.png").exists() and not (mt / "proj1" / "a.blend").exists(), "move rules apply across folders")
main.undo_organize(mres)
check((mt / "proj1" / "a.blend").exists() and (mt / "pics" / "p_in.png").exists() and not (fake / "Organized" / "Designs").exists(), "undo restores both rules' files and removes the folders it created")

# an iCloud placeholder appearing between plan and apply must not be moved
main.save_plan(mplan)
main._is_dataless = lambda st: st.st_size == 300 and False
main._is_dataless = lambda st: True
r_dl = main.apply_organize(main.load_plan(mplan["id"]), {it["id"] for it in mplan["items"]})
main._is_dataless = orig_dl
check(r_dl["moved"] == 0 and all("iCloud" in f for f in r_dl["failed"]), "at apply time, cloud-only files are refused")

# the follow-up answer is read together with the request it answers
main.save_layout({"groups": [{"name": "Designs", "description": "", "destination": "~/Organized/Designs"}], "sources": ["downloads"]})
orig_base2, orig_rules = main._parse_intent_base, main.parse_move_rules
main._parse_intent_base = lambda m: {"intent": "help", "filename": None, "extensions": [], "folder": None, "newest": False, "target_gb": None, "organize_by": "smart", "groups": []}
main.parse_move_rules = lambda m: mrules
ev = list(main.chat_events(f"{mt} please", sentence))
main._parse_intent_base, main.parse_move_rules = orig_base2, orig_rules
kinds = [e.split("\n")[0] for e in ev]
check("event: plan" in kinds, "answering with just a folder path completes the earlier .blend request")
main._parse_intent_base = lambda m: {"intent": "help", "filename": None, "extensions": [], "folder": None, "newest": False, "target_gb": None, "organize_by": "smart", "groups": []}
ev2 = list(main.chat_events("hello there", sentence))
ev3 = list(main.chat_events("what should I do about the long list of unrelated things I mentioned yesterday afternoon", sentence))
main._parse_intent_base = orig_base2
check("event: plan" not in [e.split("\n")[0] for e in ev2 + ev3], "an unrelated message is not merged with the earlier request when it is long")
ev4 = list(main.tidy_events("organize", {"organize_by": "type", "folder": None}, [], "organize"))
check('"ask": true' in "".join(ev4), "clarifying questions are flagged so the UI can send the answer back with its context")
main.clear_layout()

print("\nall tidy safety checks passed")
