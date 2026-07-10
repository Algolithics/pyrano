# pip and pypi api 
# getting metadata and resolving depndencies by pip dry run ONLY WHEELS !



from .io_supl import *
from .local_env import * 
import subprocess  






def run_subproc(cmd):
    try:
        my_env = os.environ.copy()
        my_env["PYTHONUTF8"] = "1" 
 
        _cmd_type=''
        _strcmd=str(cmd).lower()
        _cmd_tt={'dry':' DRY INSTALL (*) ', 'install':' INSTALL (!) ', 'download':' ... download ... ' }
        for tt in _cmd_tt.keys():
            if tt in _strcmd:
                _cmd_type=_cmd_tt[tt]
                break
        
        cmd=[sys.executable, '-m']+cmd 
        
        print( f"\n[{_cmd_type}] Runnig subprocess : {cmd} with opt: capture_output=True, text=True, encoding='utf-8' ,  errors='replace', env= my_env  \n")    
        result = subprocess.run(cmd , capture_output=True, text=True, encoding="utf-8" ,  errors="replace", env=my_env     ) 
        if result.stderr and 'error' in result.stderr.lower() : 
            return {'err':f"CMD {cmd} failed, reason: {result.stderr}" } 
        else:  
            return {'result': result.stderr  if str(result.stdout).strip()=='' else result.stdout } 
            
    except Exception:
        return {'err':f"CMD {cmd} failed, reason: {format_exc()}" }

            

    
def pip_actual_install(code, update=False ):
    
    _ok=False
    dd=load_install_code(code) if type(code)!=dict else code # allows to pass install dict 
    if 'err' in dd:
        oprint(dd)
    else:     
        if dd['main_package']['name']=='pip':   
            _ok=install_pip( dd['files_to_install'][0]['local_file_path'] ) 
        else:
            if not update:
                ddii=is_package_installed(dd['main_package']['name'], dd['main_package']['version']) #
                if ddii['is_version_installed']:
                    print(f"\nPackage {dd['main_package']['name']} is already installed with this version {ddii['version_installed']} - uninstall it manually if you really need to reinstall the same version!\n")
                elif ddii['is_package_installed']:
                    print(f"\nPackage {dd['main_package']['name']} is already installed (version {ddii['version_installed']}) - to force update to {dd['main_package']['version']} use --update flag\n")
                    if 'install_file' in dd:
                        print(f"pyrano --i {code} --update")
                    return _ok
                    
            if 'install_file' in dd:
                oprint(dd['main_package'] ,f"Installing package from {dd['install_file']}")
                
            print("\nSource files to install:")
            for fi in dd["files_to_install"]:
                print(f"\t{fi['local_file_path']}, {fi['sha256']}")
        
            if 'WARNINGS_SUMMARY' in dd   :
                _lw=len(dd['WARNINGS_SUMMARY'])
                _msg=f"\n\nDo you want to install the package {dd['main_package']['name']} [details above] ? (y/n): "
                if _lw:
                    oprint(dd['WARNINGS_SUMMARY'],'WARNINGS_SUMMARY')
                    _msg=f"\n\nDo you want to install the package {dd['main_package']['name']} with {_lw} warnings [details above] ? (y/n): "
                if 'install_file' in dd:    
                    confirm = input(_msg)
                    if confirm.lower() != 'y':
                        print('Installation cancelled' )
                        return _ok
                    
                if _lw>0 and 'install_file' not in dd:
                    confirm = input("[double check] Are you sure? (y/n): ")
                    if confirm.lower() != 'y':
                        print('Installation cancelled' )
                        return _ok
            
            cmd=["pip", "install", 'file_path_whl' , '--no-deps', '--no-index' ]   
     
            for ii, di in enumerate(dd['files_to_install'][::-1]):  
                cmd[2]=di['local_file_path'] 
                result = run_subproc( cmd) 
        
                if 'err' in result  : 
                    _errm=f"\n * Installation failed, reason  {result['err']}"  
                    _errm+=f"\n{result['err']}\n" 
                    print(_errm )
                    return _ok
                else: 
                    print(result['result'].replace('\n','\n\t')+'\n') 
                    
            _ok=True 
                
        if _ok and 'install_file' in dd:
            Path(dd['install_file']).unlink()
        
        if _ok and 'update_after_install' in dd:
            if dd['update_after_install']=='env-audit.json':
                update_audit_env()
            elif dd['update_after_install'].startswith('prepared-requirements-'):
                update_parsed_req_file( dd['update_after_install'] ) 
    
    
    return _ok



def update_parsed_req_file(fp):
    dd=read_file(fp, dtype='txt', encoding="utf-8")
    if 'err' in dd:
        return dd
    else:
        j=json.loads(dd['txt'])    
        j2=[]
        
        if "A. to install" in j:
            
            for ji in j["A. to install"]:  
                _dd=parse_dependency(ji['requirement'])
                if 'err' in _dd:
                    return _dd 
                ddp=is_package_installed(ji['name'], test_fun=_dd["test_fun"] ) 
                if ddp['is_package_installed'] and ddp['is_version_installed']  :
                    print(f"\nRequirement {ji['requirement']} already satisfied  - removing!") 
                    j["B. already satisfied"].append(ji)
                else:     
                    j2.append(ji)
        
        j["A. to install"]=j2
        if len(j2)==0:
            print(f"\nAll packages from {fp}  cleared/updated.\n")
            oprint(j,f'Deleting {fp}')
            Path(fp).unlink()    
        else:    
            _sum=json.dumps(j , indent=2)   
            oprint( write_txt_file(fp, _sum,  overwrite=True) , f'Updated {fp}' )
        
        return j 



def isoform_to_dt_age(now,upload_time_str):   
    upload_date = datetime.fromisoformat(upload_time_str.replace('Z', '+00:00'))        
    age=int( round( (now - upload_date).total_seconds() / 86400 ,0) )   
    return upload_date, age
    


def pypi_api_get_package_data(package_name, version='any'):
    """
        Fetch metadata from PyPI JSON API - all version for any 
        For version!=any  : get sdist tar.gz:  expected_pypi_sha256, pypi_file_url
    """
    url = f"https://pypi.org/pypi/{safe_url_args(package_name)}/json"
    if version!='any':
        url=f'https://pypi.org/pypi/{safe_url_args(package_name)}/{safe_url_args(version)}/json'
    
    rdd=req_http('GET', url  )
    
    if 'err' in rdd: 
        return rdd 
        
    data= rdd['json'] 
    
    if version!='any':  
        data['releases']={version:data['urls']} 
        
    return data 




def pip_dry_install_get_report(package_name,version,  _config): 
        
    blocking=[] 
    will_download=[] 
    already_satisfied=[]
    ddstr=[]
    collecting_versions={}
    notif=[]
     
    pip_cache=_config["cache_dirs"]['pip_cache']  
    pip_wheels=_config["cache_dirs"]['pip_wheels']  
   
    cmd=["pip", "install", f"{package_name}=={version}", "--dry-run","--report", "-", "--cache-dir", str(pip_cache), "--only-binary=:all:"] 
   
    result = run_subproc(cmd)
    
    if 'err' in result : 
        blocking.append({'err': f"check cache - seems it needs manual clearing - delete files/folders inside {pip_cache} \n stderr:\n{result['err']}" }) 
        ddstr.append(result['err'])
        return  will_download, already_satisfied, blocking ,ddstr,collecting_versions,notif
     
    
    collected=0
    for li in result['result'].split('\n'):
        li=li.strip()   
        
        if li.startswith("Would install"): 
            break
        elif len(ddstr)>0:
            ddstr.append(li) 
            
        elif li.startswith("Using cached"): 
            s1=li[13:].strip().split()
            s1[0]=s1[0].replace('.whl.metadata','.whl')
            if s1[0] not in will_download: 
                will_download.append(s1[0])   
            
        elif li.startswith("Downloading"):
            s1=li.split()  
            s1[1]=s1[1].replace('.whl.metadata','.whl')
            if s1[1] not in will_download: 
                will_download.append(s1[1])  
        elif li.startswith("Collecting"): 
            
            collected+=1
            if collected==1: # main package pass 
                continue   
                
            dep_str=li[10:].split(' (from ')[0].strip()   
            dep_dd=parse_dependency(dep_str ) 
            if 'err' in dep_dd:
                blocking.append({'err': f"[pip_dry_install_get_report] bad dependency {dep_str} \n{dep_dd['err']}" }) 
                ddstr.append(result['result'])
                return  will_download, already_satisfied, blocking ,ddstr,collecting_versions,notif 
            
            if 'name' in dep_dd:  
                name_lower=dep_dd['name'].lower() 
                collecting_versions[name_lower]=dep_dd  
            else:
                notif.append(dep_dd['NOTE'])
            
        elif li.startswith("Requirement already satisfied:"):
            already_satisfied.append( ':'.join(li.split(':')[1:]) ) 
        elif li.startswith("{"):
            ddstr.append(li)  
    
    if not ddstr:
        ddstr.append(result['result'])
    
    return  will_download, already_satisfied, blocking   ,ddstr,collecting_versions, notif



# "downloading" from local cache after pip dry run - easy way to extract the file which is renamed 
def download_wheel_verify_hash(name, version, expected_wheel_sha256, _config):    
    
    pip_cache=_config["cache_dirs"]['pip_cache']  
    pip_wheels=_config["cache_dirs"]['pip_wheels']   
    
    # before start actually check if file already there! 
    test_file_init=f"{name}-{version}-*.whl" 
    
    testp=list( Path(pip_wheels).glob(test_file_init) )
    if testp:
        wheel=str(testp[0])
        dd=verify_local_sha256( wheel, expected_wheel_sha256)    
        if dd['confirmed']:
            return {'name': name, 'version': version}, wheel , dd["hash"] 
    
        
    name_and_version=f"{name}=={version}" 
    command = [    "pip", "download", name_and_version,    "--dest", str(pip_wheels),    "--cache-dir", str(pip_cache),    "--no-deps", "--only-binary=:all:" ]  

    res = run_subproc(command)  
    
    if 'err' in res: #'ERROR:' in res.stderr : 
        return {}, f"pip download {name} {version} failed: {res['err']}"   
    
    def extract_line_key(lines, keystr):
        tmp=[]
        for li in lines.split('\n'):
            li=li.strip()
            if li.startswith(keystr):
                split_key=li.split(keystr)
                x=split_key[1].strip().split()
                tmp.append(x[0] )
        return tmp 
        
    plist=extract_line_key(res['result'], 'Saved')
    if len(plist)==0: #
        plist=extract_line_key(res['result'], 'File was already downloaded') 
    
    if len(plist)==0:
        return {}, f"No wheel file?? {name} {version} extract_line_key: {plist} run_subproc: {res['result']}  ", None
    
    
    wheel=plist[0]
    ddnv=parse_wheel_filename(Path(wheel).name)   
    if 'err' in ddnv:
        return {}, f"BAD wheel file? {wheel} error: {ddnv} ", None
         
    dd=verify_local_sha256( wheel, expected_wheel_sha256)  
    if dd['confirmed']:
        return ddnv , wheel , dd["hash"]
    return {}, f"BAD local hash of {wheel} expected {expected_wheel_sha256}, got {dd['hash']}", None 

    

 
def parse_dependency(dep_str ): # Example dep_string: "google-api-core[grpc]<3.0.0,>=2.11.1,!=2.12.0"
    if 'git+' in dep_str: 
        return {'NOTE':f"Pass {dep_str} contains git+"}
    try:
        req = Requirement(dep_str)
        
        if type(req)==dict and 'err' in req:
            return req 
        
        if req.marker and not req.marker.evaluate(): #  "is_applicable": eg. This evaluates the string 'sys_platform == "win32"' "importlib-metadata; python_version < '3.8'"
            return {'NOTE':f"Pass {dep_str} not applicable in this env/os."}
            
        _versions_req=[  {'operator':spec.operator, 'version':spec.version}  for spec in req.specifier ]
        
        return { "name": canonicalize_name(req.name), # "extras": list(req.extras), 
                "test_fun":lambda x: req.specifier.contains(x)  ,
                "versions": _versions_req,    
                "dep_str":dep_str,
                "exact1": len(_versions_req)==1 and str(_versions_req[0]['operator']) == '=='
            }   
    except Exception:
        return {'err': f"[parse_dependency] bad requirement {dep_str} \n{format_exc()}" }
        
  
 
# updating before analyzing 
def update_audit_env():
    dd=read_file('env-audit.json', dtype='txt', encoding="utf-8")
    if 'err' in dd:
        return dd
    else:
        j=json.loads(dd['txt'])    
        j2=[]
        for ji in j:   
            ddp=is_package_installed(ji['name'] )  
            
            if ddp['is_package_installed'] and ddp['version_installed'] in ji['fixed_in']:
                print(f"\nPackage {ji['name']} updated from {ji['version']} to {ddp['version_installed']} - removing!")  
            else:     
                j2.append(ji)
                
        _sum=json.dumps(j2, indent=2,  sort_keys=True)  
            
        if len(j2):
            oprint( write_txt_file(f'env-audit.json', _sum,  overwrite=True) , 'Updated environment audit saved' )
        else:
            print(f"\t All packages from audit  cleared/updated - deleting file env-audit.json") 
            Path('env-audit.json').unlink()    
        
        return j2
        
        
 
# analyze_requirements_file, extract_toml_dependencies 
def analyze_requirements_file(file_path, _recur=False ):
    to_install = []
    rejected_lines = []
    already_satisfied = []

    dd = read_file(file_path )
    if 'err' in dd :
        return {'err': f"Error reading requirements file {file_path}: {dd['err']}" }
    
    lines = dd['txt'].splitlines()
    
    # Regex pattern: Valid package names must start with a letter or number
    pure_package_start = re.compile(r'^[a-zA-Z0-9]')

    for line in lines:
        cleaned_line = line.strip()
        
        if not cleaned_line:
            continue 
        if pure_package_start.match(cleaned_line) and 'http' not in cleaned_line.lower():
            dd3=parse_dependency(cleaned_line )
            if 'NOTE' in dd3:
                rejected_lines.append(f"{dd3['NOTE']} for line {cleaned_line}")
                continue
            elif 'err' in dd3:
                return dd3
                
                
            dd4=is_package_installed(dd3['name'], test_fun=dd3['test_fun']) 
            if dd4['is_version_installed']:
                already_satisfied.append({'requirement':cleaned_line,'name':dd3['name'] , 'status':f"already satisfied, version={dd4['version_installed']}"}) 
            else:
                if dd4['is_package_installed']:
                    to_install.append({'requirement':cleaned_line,'name':dd3['name'],'status':f"this version not installed (version currently installed: {dd4['version_installed']})"})  
                else:
                    to_install.append({'requirement':cleaned_line,'name':dd3['name'],'status':'not installed'})  
        else:
            recur_r,recur_trash=[],[]
            if cleaned_line.startswith('-r') :
                _s=cleaned_line.split('-r')
                if len(_s)>1 and _s[1].strip() not in file_path:
                    dd2=analyze_requirements_file(_s[1].strip(), _recur=True )
                    if 'err' in dd2:
                        cleaned_line=f"Error for line: {cleaned_line}: {dd2}"
                    else:
                        if dd2['to_install']:
                            to_install.extend(dd2['to_install'])
                        if dd2['rejected_lines']:
                            rejected_lines.extend(dd2['rejected_lines']) 
                        if dd2['already_satisfied']:
                            already_satisfied.extend(dd2['already_satisfied'])  
                else:
                    cleaned_line=f"Bad -r for line: {cleaned_line} " 
            else:
                if recur_r:
                    to_install.extend(recur_r) 
                    rejected_lines.extend(recur_trash)
                else:
                    rejected_lines.append(cleaned_line)
    
    if not _recur:
        return save_parsed_req(file_path, to_install,already_satisfied , rejected_lines) 
            
    return {'to_install':to_install, 'already_satisfied':already_satisfied, 'rejected_lines':rejected_lines}




def save_parsed_req(file_path, to_install,already_satisfied , rejected_lines):
    p=Path(file_path)
    f2='prepared-requirements-'+p.name.lower().replace('.txt','.json').replace('.toml','.json') 
    
    summary={'A. to install': to_install
            , 'B. already satisfied': already_satisfied
            , 'S. source': file_path
            , 'Z. rejected lines': rejected_lines
    }
    oprint(summary,f'Parsed requirement file {file_path}')
    fw=write_txt_file(f2, json.dumps(summary, indent=4,  sort_keys=True),  overwrite =True)
    return fw



 
def extract_toml_dependencies(toml_file):

    dd=read_file(toml_file  )
    if 'err' in dd:
        return dd

    req = []

    try:
        import tomllib  # Available in Python 3.11+    
        try: 
            req = tomllib.loads(dd['txt'])["project"]["dependencies"]  
        except Exception:
            return {'err': f"Failed to read requirements from {toml_file}: {format_exc()}"}
            
    except Exception: # try manual   
        if 'err' in dd:
            return dd
        clean_toml = re.sub(r'#.*', '', dd['txt']) # remove comments  
        
        pattern = r'^\s*dependencies\s*=\s*\[([\s\S]*?)\n\s*\]'
        
        match = re.search(pattern, clean_toml, re.MULTILINE | re.DOTALL)
        if not match:
            return {'err': f"Empty file / no requirements? {dd['txt']}"}
            
        raw_content = match.group(1) 
        for line in raw_content.splitlines():  
            for li in line.strip().split(',') :
                clean_dep = li.strip(' "\'') # Remove surrounding quotes (handles ' and ") 
                if clean_dep:
                    req.append(clean_dep)
 
    to_install = []
    rejected_lines = []
    already_satisfied = []
    
    for clean_dep in req:   
        if clean_dep: 
            dd3=parse_dependency(clean_dep )
            if 'NOTE' in dd3:
                rejected_lines.append(f"{dd3['NOTE']} for line {clean_dep}")
                continue
            elif 'err' in dd3:
                return dd3
                
            dd4=is_package_installed(dd3['name'], test_fun=dd3['test_fun'])
            if dd4['is_version_installed']:
                already_satisfied.append({'requirement':clean_dep,'name':dd3['name'],'status':f"already satisfied, version={dd4['version_installed']}"}) 
            else:
                to_install.append({'requirement':clean_dep,'name':dd3['name'],'status':'not installed'}) 
                    
    return  save_parsed_req(toml_file, to_install, already_satisfied , rejected_lines)    
    
    


