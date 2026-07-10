# env related 


from .io_supl import * 

import importlib.metadata
from importlib.metadata import version as import_version, PackageNotFoundError




def is_venv():
    return sys.prefix != sys.base_prefix



def installed_packages():
    distributions = importlib.metadata.distributions()
    dd=[]
    for dist in distributions:  
        dd.append( {'name':dist.metadata['Name'], 'version':dist.version} )
    return sorted(dd,key=lambda x:x['name'].lower() )
    

     
def is_package_installed(name, version=None, test_fun=None): #{'is_package_installed':True, 'is_version_installed':True, 'version_installed':x }
    try: 
        x=import_version(name)
        if  test_fun: 
            return {'is_package_installed':True, 'is_version_installed':test_fun(x) , 'version_installed':str(x) } 
        elif version:
            return {'is_package_installed':True, 'is_version_installed':str(x)==str(version), 'version_installed':str(x) } 
        else:    
            return {'is_package_installed':True, 'is_version_installed':True, 'version_installed':str(x) } #f"\nPackage {name} is already installed (version: {x}) !" 
    except PackageNotFoundError: 
        return {'is_package_installed':False, 'is_version_installed':False, 'version_installed':None }    
        





  
def search_pip(_cfg,    min_age=None, verify_fun=None, url='https://pypi.org/pypi/pip/json' , vuln_verif_fun=None):   
    
    dtnow=datetime.now(timezone.utc) 
    virus_total_attempts=_cfg['MAX_ATTEMPTS']
    min_age=min_age or _cfg['MIN_AGE_DAYS'] 
    
    if 'pipversion' in _cfg:
        print(f"\nSearching pip version {_cfg['pipversion']}  ")
        min_age=-1
    else:
        print(f"\nSearching pip for condition MIN_AGE_DAYS {min_age} , MAX_ATTEMPTS {virus_total_attempts} / from config.json") 
    
    _a_nr=0
    while url: 
        dd=req_http('GET', url )  
        releases=dd['json']['releases']
        sorted_releases = sorted(    releases.items(),    key=lambda x: x[1][0]["upload_time"] if x[1] else "1970-01-01T00:00:00",    reverse=True)
        for version, files in sorted_releases: #[:30]:
        
            if 'pipversion' in _cfg :
                if not _cfg['pipversion'].startswith(version) and not version.startswith(_cfg['pipversion']): 
                    continue     
                print(f"Matched version {version} for condition {_cfg['pipversion']}")
            
            for fi in files:
                if 'packagetype' not in fi or fi['packagetype']!='bdist_wheel':
                    continue 
                elif 'yanked' in fi and fi['yanked'] :
                    continue 
                
                published_at=datetime.strptime(fi['upload_time'],'%Y-%m-%dT%H:%M:%S').replace(tzinfo=timezone.utc)  
                age_days=int( round( (dtnow-published_at).total_seconds() / 86400 ,0) )  
                if age_days<min_age: 
                    continue 
                elif 'pipversion' not in _cfg:
                    print(f"Matched version {version}, age_days {age_days} for condition min_age {min_age}")

                declared_sha256= fi['digests']['sha256']
                print(f"Trying Virus Total for version {version}, \nurl {fi['url']}, \ndeclared_sha256 {declared_sha256}")
                virus_total_dd=verify_fun(declared_sha256, _cfg )
                if 'err' in virus_total_dd:
                    oprint(virus_total_dd, f"VIRUS TOTAL ERROR for version {version}") 
                    break
                            
                if _a_nr < virus_total_attempts : 
                    _a_nr+=1
                else:
                    return {'err': f"Could not match release - MAX OUT virust total attempts!"} 
            
                tmp_dd={ki:fi[ki] for ki in ['filename', 'packagetype', 'digests', 'size', 'upload_time', 'url' ]  }
                tmp_dd['age_days']=age_days
                
                oprint(tmp_dd, f'MATCHED RELEASE age_days {age_days}, ATTEMPT NR {_a_nr}/{virus_total_attempts}') 
                
                vt_datetime=datetime.strptime(virus_total_dd['first_submission_date'],'%Y-%m-%dT%H:%M:%Sz').replace(tzinfo=timezone.utc)  
                
                _time_delta =  round( (vt_datetime-published_at).total_seconds() / 86400 ,4)  
                if _time_delta<0:
                    virus_total_dd['WARNING']=f"Virus Total first submitted before release? = {_time_delta} days"
                elif _time_delta>0.5*age_days:
                    virus_total_dd['WARNING']=f"Virus Total first submitted much later then release? = {_time_delta} days" 
                    
                oprint(virus_total_dd, f'VIRUS TOTAL REPORT for sha256:{declared_sha256}')  
                
                
                
                vuln_counter,  bad_list ,  unknown_list  = vuln_verif_fun('pip', version, timeout=30) 
                
                if ( len(bad_list)+len(unknown_list)>0 ) or 'err' in vuln_counter:    
                    _msg="These are significant vulnerabilities - do you accept them?"
                    if bad_list: 
                        oprint(bad_list, f"Warning Bad vulnerabilities for 'pip' {version}")
                    if unknown_list: 
                        oprint(unknown_list, f"Warning Unknown vulnerabilities for 'pip' {version}")
                    if 'err' in vuln_counter:       
                        _msg="Failed to get vulnerabilities - want to proceed without them?"
                        
                    confirm = input(f"{_msg}: [y]es, [n]o - search next, [e]xit? [y/n/e] ") 
                    if confirm  == 'e': 
                        return {'cancell':True}
                    elif confirm  == 'n': 
                        continue  
                        
                    confirm = input(f"[Double check] {_msg}: [y]es, [n]o - search next, [e]xit? [y/n/e] ") 
                    if confirm  == 'e': 
                        return {'cancell':True}
                    elif confirm  == 'n': 
                        continue  
                        
                elif vuln_counter[version] :   
                    oprint(vuln_counter[version], f"Warning vulnerabilities for 'pip' {version}")   
                    confirm = input(f"These are recognized as moderate vulnerabilities - do you accept them?: [y]es, [n]o - search next, [e]xit? [y/n/e] ") 
                    if confirm  == 'e': 
                        return {'cancell':True}
                    elif confirm  == 'n': 
                        continue     
                else:
                    rprint(f"\n[green] Good - Google api.osv.dev returned zero vulnerabilities for pip=={version} [/]\n" )  
                        
                        
                        
                confirm = input(f"Decide action: [d]ownload, [s]earch next, [e]xit? [d/s/e] ") 
                if confirm  == 'e': 
                    return {'cancell':True}
                elif confirm  != 'd': 
                    continue
                    
                url_split = fi['url'].split('/')  
                file_path = str( Path(_cfg['cache_dirs']['pip_wheels']) / url_split[-1] )   
                ddd=download(fi['url'], file_path, sha256=declared_sha256  )
                if 'err' in ddd:
                    return ddd
                    
                dd_hash={}
                if 'dd_hash' in ddd:
                    dd_hash=ddd['dd_hash']
                else:
                    dd_hash=verify_local_sha256(file_path,declared_sha256 )
                
                if not dd_hash['confirmed']:
                    return dd_hash 
                else:
                    oprint( dd_hash, f"Sha256 verified!" )
                    
                
                tmp_dd['file_path']=file_path #ddd['file_path'] 
                
                return tmp_dd #{ ck:ai[ck] for ck in collect_asset_keys} ['filename', 'packagetype', 'digests', 'size', 'upload_time', 'url', file_path,tmp_dd  ] 
                        
        url=dd['next'] if 'next' in dd else None
        print(f"\n... requesting next page {url} ...\n")
 
    _err_conditions=f" version {_cfg['pipversion']} " if 'pipversion' in _cfg    else f" min age days {min_age} "
    return {'err': f"Could not match release for  url= {url}, conditions: {_err_conditions}  "} 



def get_env_path():

    if not is_venv():
        return {'err': f"Not running inside venv - activate env first!"} 
    # find env path 
    import site  
    site_packages_path=''
    _list=site.getsitepackages()
    for pp in _list:
        if pp.endswith('site-packages'): # and 'venv' in pp:
            site_packages_path = str(Path(pp).resolve())
            break 
            
    if not site_packages_path:
        return {'err': f"Could not find the site_packages_path: { _list } - make sure the path also contains the '*venv*' directory! "}
        
    if site_packages_path:
        rprint(f"\n[green] === RUNNING INSIDE ENV: {site_packages_path} === [/]\n")
        
    return {'site_packages_path': site_packages_path}



def has_pip(site_packages_path):   
    p=Path(site_packages_path )
    ppip=list(p.glob('pip'))  
    return len(ppip)>0 
    
    

def uninstall_pip(site_packages_path ):  
        
    p=Path(site_packages_path )
    ppip=list(p.glob('pip'))+list(p.glob('pip-*dist-info'))  
    if ppip:
        rprint(f"\n[red] Package pip is already installed in the current venv {site_packages_path} - uninstall first![/]")
        rprint(f"[red] Remove following files to install new pip:[/]")
        for pp in ppip:
            rprint(f"[red] {pp}[/]")
        return True 
        
    return False  
        


# dd['file_path'], site_packages_path
def install_pip(file_path, site_packages_path=None  ):

    if not site_packages_path:
        site_packages_path=get_env_path()
        if 'err' in site_packages_path:
            oprint(site_packages_path, "No env ?" )
            return False #site_packages_path 
        site_packages_path=site_packages_path['site_packages_path'] 
        
    # first test not installed- if comes from diff path then get pip need it again!
    ddp=is_package_installed('pip' )
    
    if ddp['is_package_installed']:
        uninstall_pip(site_packages_path)
        return False
        
    wheel_path = str(Path(file_path).resolve())
    print(f"\nInstalling {wheel_path} in {site_packages_path}")
    zipfile.ZipFile(wheel_path).extractall(site_packages_path) 
    
    ddp2=is_package_installed('pip' )
    
    if ddp2['is_package_installed']: 
        oprint( is_package_installed('pip' ) , 'Package pip installation succcess!' )
    else:
        rprint(  '\n[red] Package pip installation FAILED ![/]\n' )   
        return False
        
    return True
        
        
    

def get_pip( cfg,min_age,verify_fun, vuln_verif_fun): 
        
    site_packages_path=cfg["site_packages_path"]  
 
    ddp=is_package_installed('pip' )
    
    if ddp['is_package_installed']: 
        uninstall_pip(site_packages_path)
        rprint(  '\n[red] Package pip installation FAILED![/]\n' )   
        return  

    dd=search_pip( cfg,  min_age , verify_fun, vuln_verif_fun=vuln_verif_fun ) # gets ['filename', 'packagetype', 'digests', 'size', 'upload_time', 'url', file_path,tmp_dd  ] 
    if 'err' in dd or 'cancell' in dd:
        oprint(dd,'Search pip finished')
        return dd  
       
       
    _q=[f"Install {dd['file_path'] } in the current env ? [y/n] ", f"Confirm ? [y/n] "]
    for qi in _q: 
        if input(qi)   == 'n': 
            return {} 
    
    install_pip(dd['file_path'], site_packages_path)   