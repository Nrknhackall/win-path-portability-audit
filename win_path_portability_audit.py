"""Audit Windows filename compatibility without modifying files or following links."""
from __future__ import annotations
import argparse,json,os,re,stat,sys,unicodedata
from pathlib import Path
from typing import Any
INVALID=set('<>:"/\\|?*')
DEVICES={"CON","CONIN$","CONOUT$","PRN","AUX","NUL",*(f"COM{i}" for i in range(1,10)),*(f"LPT{i}" for i in range(1,10)),*(f"COM{n}" for n in "¹²³"),*(f"LPT{n}" for n in "¹²³")}

def _is_link_or_reparse_point(path:Path)->bool:
    if path.is_symlink(): return True
    isjunction=getattr(os.path,"isjunction",None)
    if isjunction is not None and isjunction(path): return True
    try: attributes=path.lstat().st_file_attributes
    except (AttributeError,OSError): return False
    return bool(attributes & getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400))

def component_issues(name:str)->list[str]:
    issues=[]
    if not name or name in (".",".."): issues.append("special_component")
    if any(ch in INVALID or ord(ch)<32 for ch in name): issues.append("forbidden_character")
    if name.endswith((" ",".")): issues.append("trailing_space_or_dot")
    normalized=name.rstrip(" .")
    device_base=normalized.split(".",1)[0].rstrip(" .").upper()
    if device_base in DEVICES: issues.append("reserved_device_name")
    if unicodedata.normalize("NFC",name)!=name: issues.append("non_nfc_unicode")
    return issues

def collision_groups(names:list[str])->list[list[str]]:
    groups:dict[str,list[str]]={}
    for name in names:
        key=unicodedata.normalize("NFC",name.rstrip(" .")).casefold()
        groups.setdefault(key,[]).append(name)
    return [sorted(group,key=lambda name:(name.casefold(),name)) for group in groups.values() if len(group)>1]

def audit(root_path:str|os.PathLike[str])->dict[str,Any]:
    root=Path(root_path)
    if _is_link_or_reparse_point(root) or not root.exists() or not root.is_dir(): raise ValueError("path must be an existing directory that is not a link or reparse point")
    root=root.resolve(); issues=[]; errors=[]; files=0; directories=0; pending=[root]
    while pending:
        folder=pending.pop()
        try:
            with os.scandir(folder) as scan: entries=list(scan)
        except OSError as exc:
            errors.append({"path":str(folder),"error":str(exc)}); continue
        visible=[]
        for entry in entries:
            path=Path(entry.path)
            try:
                if _is_link_or_reparse_point(path): continue
                is_dir=entry.is_dir(follow_symlinks=False)
                if is_dir: directories+=1; pending.append(path)
                else: files+=1
                visible.append((entry.name,path))
                for code in component_issues(entry.name):
                    issues.append({"path":str(path),"code":code,"name":entry.name})
            except OSError as exc: errors.append({"path":str(path),"error":str(exc)})
        for group in collision_groups([name for name,_ in visible]):
            for name in group:
                path=next(path for candidate,path in visible if candidate==name)
                issues.append({"path":str(path),"code":"windows_name_collision","name":name,"collides_with":[other for other in group if other!=name]})
    issues.sort(key=lambda item:(item["path"].casefold(),item["code"]))
    errors.sort(key=lambda item:item["path"].casefold())
    return {"root":str(root),"files_scanned":files,"directories_scanned":directories,"issue_count":len(issues),"issues":issues,"errors":errors,"complete":not errors}

def main(argv:list[str]|None=None)->int:
    p=argparse.ArgumentParser(description="Find filenames that are invalid or collision-prone on Windows.")
    p.add_argument("directory"); p.add_argument("--format",choices=("text","json"),default="text")
    a=p.parse_args(argv)
    try: result=audit(a.directory)
    except (OSError,ValueError) as exc:
        if a.format=="json": print(json.dumps({"directory":a.directory,"error":str(exc)},ensure_ascii=True,indent=2))
        else: print(f"error: {exc}",file=sys.stderr)
        return 2
    if a.format=="json": print(json.dumps(result,ensure_ascii=True,indent=2))
    else:
        print(f"files={result['files_scanned']} directories={result['directories_scanned']} issues={result['issue_count']}")
        for item in result["issues"]: print(f"{item['code']}: {item['path']}")
        if result["errors"]: print(f"scan incomplete: {len(result['errors'])} read errors",file=sys.stderr)
        if not result["issues"] and result["complete"]: print("no Windows filename portability issues found")
    return 1 if result["issues"] or result["errors"] else 0
if __name__=="__main__": raise SystemExit(main())
