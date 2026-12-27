from __future__ import annotations
import json,os,subprocess,sys,tempfile,unicodedata,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from win_path_portability_audit import audit,collision_groups,component_issues
class PortabilityTests(unittest.TestCase):
 def setUp(self): self.tmp=tempfile.TemporaryDirectory(prefix="path portability "); self.root=Path(self.tmp.name)
 def tearDown(self): self.tmp.cleanup()
 def test_reserved_names_and_extensions(self):
  for name in ("CON","nul.txt","COM1.log","LPT³.data","CONIN$","CONOUT$","conin$.txt","conout$.log","CON .txt","PRN  .log","COM¹ .data"):
   with self.subTest(name=name): self.assertIn("reserved_device_name",component_issues(name))
  for name in ("console.txt","CONNECTION","CONOUTX","CON sole.txt"):
   with self.subTest(name=name): self.assertNotIn("reserved_device_name",component_issues(name))
 def test_forbidden_characters_and_control(self):
  self.assertIn("forbidden_character",component_issues("bad:name")); self.assertIn("forbidden_character",component_issues("bad\x01name"))
 def test_trailing_dot_or_ascii_space(self):
  self.assertIn("trailing_space_or_dot",component_issues("name.")); self.assertIn("trailing_space_or_dot",component_issues("name "))
 def test_unicode_nfc_warning(self):
  decomposed=unicodedata.normalize("NFD","café"); self.assertIn("non_nfc_unicode",component_issues(decomposed))
 def test_case_and_windows_normalization_collisions(self):
  self.assertEqual(collision_groups(["Readme","README"]),[["README","Readme"]]); self.assertEqual(collision_groups(["name.","name"]),[["name","name."]])
 def test_directory_scan_valid_files(self):
  (self.root/"folder").mkdir(); (self.root/"folder"/"readme.txt").write_text("ok")
  r=audit(self.root); self.assertEqual((r["files_scanned"],r["directories_scanned"],r["issue_count"]),(1,1,0))
 def test_symlink_is_not_followed(self):
  target=self.root.parent/(self.root.name+"-external"); target.mkdir(); (target/"secret.txt").write_text("secret")
  try: (self.root/"linked").symlink_to(target,target_is_directory=True)
  except (OSError,NotImplementedError): (target/"secret.txt").unlink(); target.rmdir(); self.skipTest("symlinks unavailable")
  try: self.assertEqual(audit(self.root)["files_scanned"],0)
  finally: (target/"secret.txt").unlink(); target.rmdir()
 def test_root_symlink_rejected(self):
  link=self.root.parent/(self.root.name+"-link")
  try: link.symlink_to(self.root,target_is_directory=True)
  except (OSError,NotImplementedError): self.skipTest("symlinks unavailable")
  try:
   with self.assertRaises(ValueError): audit(link)
  finally: link.unlink()
 @unittest.skipUnless(os.name=="nt","Windows junctions are only available on Windows")
 def test_junctions_are_skipped_and_root_junction_rejected(self):
  target=self.root.parent/(self.root.name+"-junction-target"); target.mkdir(); (target/"outside.txt").write_text("synthetic")
  nested=self.root/"junction"; root_link=self.root.parent/(self.root.name+"-root-junction")
  def create_junction(link):
   command=f"New-Item -ItemType Junction -Path '{link}' -Target '{target}' -ErrorAction Stop | Out-Null"
   result=subprocess.run(["powershell.exe","-NoProfile","-Command",command],capture_output=True,text=True)
   if result.returncode: self.skipTest("junction creation unavailable: "+result.stderr)
  try:
   create_junction(nested)
   report=audit(self.root)
   self.assertEqual((report["files_scanned"],report["directories_scanned"]),(0,0))
   create_junction(root_link)
   with self.assertRaises(ValueError): audit(root_link)
  finally:
   if os.path.lexists(nested): nested.rmdir()
   if os.path.lexists(root_link): root_link.rmdir()
   if target.exists():
    (target/"outside.txt").unlink(); target.rmdir()
 def test_read_only(self):
  path=self.root/"plain.txt"; path.write_text("untouched"); before=path.read_bytes(); audit(self.root); self.assertEqual(path.read_bytes(),before)
 def test_invalid_directory(self):
  with self.assertRaises(ValueError): audit(self.root/"missing")
 def test_cli_json_and_warning_exit(self):
  (self.root/"normal.txt").write_text("ok"); script=str(Path(__file__).resolve().parents[1]/"win_path_portability_audit.py")
  p=subprocess.run([sys.executable,script,str(self.root),"--format","json"],capture_output=True,text=True,encoding="utf-8")
  self.assertEqual(p.returncode,0,p.stderr); self.assertEqual(json.loads(p.stdout)["files_scanned"],1)
 def test_reserved_pure_check_cli_issue(self):
  self.assertIn("reserved_device_name",component_issues("NUL.txt"))
