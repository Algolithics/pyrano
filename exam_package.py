# investigate package 

import difflib

from .io_supl import *
from .scorecards_api import *
from .google_api import *
from .virus_total_api import *
from .pypi_api import * 

 


def get_dev_status(clasif):
    for ci in  clasif:
        if 'Development Status' in ci:
            return ci
    return 'None'                
                    


def get_version_wheels_and_date(files):  
    version_wheels={} 
    upload_time_str=None 
    if len(files)==0:
        return version_wheels, upload_time_str, []
        
    upload_time_str=files[0].get('upload_time_iso_8601') 
    tmp_bdist=[]
    yanked=[]
    for fi in files:
        if fi['packagetype']=='bdist_wheel' :
            if fi['yanked']:
                yanked.append(fi)
                continue 
            tmp_bdist.append(fi)
            
            version_wheels[ fi['filename'] ]={'url':fi['url'], 'size_mb':round(float(fi['size']) /1048576,3) , 'sha256':fi['digests']['sha256']  } 
        
            upload_time_str=max(upload_time_str, fi.get('upload_time_iso_8601') ) 
            
    return version_wheels, upload_time_str, tmp_bdist, yanked


  
    
#
# STEP 1 - recognize if is popular 
#
def recognition_and_typosquat(target_name_in): 
    
    target_name=canonicalize_name(target_name_in) #re.sub(r"[-_.]+", "-", target_name_in).lower()  # Standard PEP 503 normalization - single hyphen between words 
    if not target_name.isascii():
        return {'err':f"Bad package name - nonascii chars: [{target_name_in}]"}
        
    ana={'package_name_normalized':target_name, 'WARNINGS':[], 'is_popular':False}
    popular_names = get_top_packages_list(  )  
    
    if 'err' in popular_names:
        ana['WARNINGS'].append(f"[!] Popular package list file missing: { popular_names['err'] }")
    elif target_name in popular_names: 
        ana['is_popular']=True  
    else : 
        ana['WARNINGS'].append(f"[!] {target_name} is not on popular package list")

        matches = difflib.get_close_matches(target_name, popular_names, n=1, cutoff=0.8)
        
        if matches:
            ana['WARNINGS'].append(f"[!] {target_name} looks like a typosquat of '{matches[0]}") 

    return ana    
 



def try_parse_version(vv):
    try:
        return parse_version(vv)
    except Exception:
        print(f"\nBad version - could not parse for sorting: {vv},\n {format_exc()}") 
    return Version('0.0.0')





# attempts actually count after age condition satisfied - how many times to check vulnerabilities 
# 
def list_ava_versions(target_name, required_versions=None, _config=None,  main_package=False, verbose=False ):

    rejected= []
    releases={}
    devstat=''
    pypi_info_project_urls=None
    
    def _return(**kwargs):
        if 'result' in kwargs: #selected_versions
            return {'result': kwargs['result'], 'rejected':rejected # now in result version:release  , 'releases':releases
                    , 'devstat':devstat, 'pypi_info_project_urls':pypi_info_project_urls  }
        if verbose:
            oprint(kwargs,'Error')
        return {'err': kwargs['err'] }  

    days_old = _config['MIN_AGE_DAYS']      
    
    #
    # BASIC DATA SOURCE PYPI
    #  
    param_version=str( required_versions["versions"][0]['version'] )  if required_versions and required_versions['exact1'] else 'any'
    
    pypi_data = pypi_api_get_package_data(target_name,param_version) 
    if 'info' not in pypi_data:  
        if param_version!='any':
            rprint(f"\n[red] NO SUCH PACKAGE version? '{target_name}=={param_version}' try option --l {target_name} to see available versions [/] ")
        else:      
            rprint(f"\n[red]  ??? ---> NO SUCH PACKAGE? '{target_name}' ???? [/] \n")
        return _return(err=f"For {target_name} no info from pypi_data " )  
        
    pypi_info_project_urls= pypi_data.get('info', {}).get('project_urls', {})    
        
    _clasif=pypi_data.get("info", {}).get("classifiers", []) 
    devstat=get_dev_status(_clasif)
    
    
    _conditions=''
    if required_versions: 
        if main_package and param_version!='any':
            _conditions=f"{required_versions['dep_str']} "
        else:
            _conditions=f"{required_versions['dep_str']} and age >= {days_old}"
        rprint(f"[green] Listing package '{target_name}' versions for conditions {_conditions} (based on PYPI info)[/]")
    else:
        _conditions=f" age >= {days_old}"
        rprint( f"[green] Listing versions for package '{target_name}' and condition {_conditions} (based on PYPI info)[/]")
    print(f"\n Development status: {devstat}")
    
    releases = pypi_data.get('releases', {})  
    if not releases:
        return _return(err=f"For {target_name} no releases from pypi_data" )   
            
    
    sorted_versions = sorted(releases.keys(), key=try_parse_version , reverse=True) # actually best to sort here and have 1 loop! 
     
    now = datetime.now(timezone.utc)  
        
    selected_versions=[]
    _xx=[] 
    _ii=0
    for version in  sorted_versions :  
    
        if _ii>= _config["MAX_ATTEMPTS"]:
            print(f"\n Exiting version listing loop for {target_name} at {_ii} versions / due to config MAX_ATTEMPTS  {_config['MAX_ATTEMPTS']}") 
            break 
            
        if required_versions and not required_versions["test_fun"](version):   
            continue  
                
        if not releases[version ] : 
            rejected.append({version:f"Package {target_name} version {version} got no files ?"}) 
            if verbose:
                oprint(rejected[-1],f"Rejected package {target_name} version {version} ") 
            continue   
            
        
        version_wheels, upload_time_str, tmp_bdist, yanked=get_version_wheels_and_date(releases[version ]  )  
        
        upload_date, age = isoform_to_dt_age(now,upload_time_str)
 
        if len(version_wheels)==0: 
            if yanked and not tmp_bdist: 
                rejected.append({version:f"rejected {target_name} version {version} age {age} days reason -  yanked "})
            else: 
                rejected.append({version:f"rejected {target_name} version {version} age {age} days reason - no bdist_wheel! <{tmp_bdist}> "}) 
            if verbose:
                oprint(rejected[-1],f"Rejected package {target_name} version {version} ") 
            continue  
             
             
        accept_target_version, version_wheels=check_user_accepted_exceptions(target_name, version, version_wheels, _config)  
 
        
        if accept_target_version or  days_old<=age: # or (main_package and param_version!='any') : 
            _ii+=1   
            _s=f"======= {_ii}/{_config['MAX_ATTEMPTS']} Checking vulnerabilities for package {target_name} version {version} age {age} =======".upper()
            rprint(f"\n[cyan] {_s} [/]"  )
            # 
            # vulnerabilities DATA GOOGLE OSV DEV
            #
            vuln_counter,  bad_list ,  unknown_list  = osv_dev_api_get_vulnerabilities(target_name, version, timeout=10)
            
            _warning=''
            
            if ( len(bad_list)+len(unknown_list)>0 ) or 'err' in vuln_counter:  # this for main package only 
                _tmp="SIGNIFICANT Vulnerabilities\n"
                if verbose:
                    oprint(bad_list+unknown_list, f"Warning Bad or Unknown vulnerabilities for {target_name} {version}")
                if bad_list: 
                    _tmp+=f"/BAD SCORE/: {bad_list}\n" 
                if unknown_list: 
                    _tmp+=f"/UNKNOWN SCORE/: {unknown_list}\n" 
                if 'err' in vuln_counter:
                    _tmp+=f"/FAILED REQUEST/: {vuln_counter}\n"
                    oprint(vuln_counter, f"Failed to get vulnerabilities for {target_name} {version}")
                
                if not accept_target_version :     
                    if 'err' in vuln_counter:
                        rejected.append({version:f"rejected {target_name}, reason - failed to get vulnerabilities: {vuln_counter}, to except them use opt --accept {target_name}=={version} "})  
                    else:
                        rejected.append({version:f"rejected {target_name}, reason vulnerabilities - bad ({len(bad_list)}) , unknown ({len(unknown_list)}), to accept them use opt --accept {target_name}=={version} \n bad_list {bad_list}\n unknown_list {unknown_list} "})  
                    
                    if verbose:
                        oprint(rejected[-1],f"Rejected package {target_name} version {version} ") 
                    
                    continue 
                    
                _warning = f"USER REQUESTED EXCEPTION - ENSURE YOU ACCEPT - {_tmp}"   
                
            elif vuln_counter[version]:
                _warning = f"MODERATE VULNERABILITIES ({len(vuln_counter[version])}) for {target_name} {version} :\n{vuln_counter[version]} "  
             
            if not _warning:
                rprint(f"\t [green]accepted package {target_name} version {version} - no vulnerabilities found[/]")
            elif _warning.startswith('USER REQUESTED EXCEPTION'):
                rprint(f"\t [red]USER REQUESTED EXCEPTION for package {target_name} version {version} {_warning}[/]")
            else:
                print(f"\t accepted package {target_name} version {version} with {_warning}")
                
                
            tmpd={'version':version
                , 'release':releases[version ]
                , 'version_wheels':version_wheels
                , 'upload_time_str':upload_time_str
                , 'age_days':age 
                , 'accept_target_version':accept_target_version 
                , 'upload_date':upload_date}
            if _warning:
                tmpd['warning']=_warning
            else:
                tmpd['VULNERABILITIES']=f"[green]Didn't found any vulnerabilities for package {target_name} version {version} on Google osv.dev[/]"
                
                
            selected_versions.append(tmpd)
            
            tmpd={'version':version, 'age_days':age  }
            if _warning:
                tmpd['warning']=_warning
            _xx.append(tmpd)
            
            if accept_target_version :    
                break 
            
        else: 
            rejected.append({version:f"rejected {target_name}, reason - age days {age} not matching age >= {days_old} , you may adjust age by adding argument eg. --minage {age}"})      
             
    if verbose:     
        if rejected:
            _limit=_config["MAX_ATTEMPTS"]
            if len(rejected)>_limit:
                _betw= len(rejected) - 2*(_limit//2)
                rejected=rejected[:_limit//2] + [{'...':f" ... {_betw} versions between"}] +rejected[-(_limit//2):]
            oprint(rejected,f"\nRejected versions for [{target_name}] ") 
        oprint(_xx,f"\nVersions for [{target_name}] matching conditions {_conditions} ")  
    
    return _return(result=selected_versions )





def pypi_filter_versions_age(target_name, main_package=False, required_versions=None, _config=None ):

    days_old = _config['MIN_AGE_DAYS']  # subpackages may be more fresh, so to make it bit faster... 
    max_att= _config['MAX_ATTEMPTS'] 
    
    score_dd={}
    version_timeline = []
    rejected=[] 
    
    ddav=list_ava_versions(target_name, required_versions , _config, main_package   ) #selected_versions[ {}['accepted_warning'] ]
    if 'err' in ddav:
        return version_timeline, [ddav ], score_dd # 2026 06 15 
        # return version_timeline, [ddav['err']], score_dd
    elif not ddav['result']:
        return  [ ], ddav['rejected'] , score_dd # 2026 06 15 
        
    selected_versions=ddav['result']
    rejected=ddav['rejected'] 
    
    devstat=ddav['devstat']       
    pypi_info_project_urls=ddav['pypi_info_project_urls']   
    
    for ii in range(7,10):
        if f"Development Status :: {ii}" in devstat:   
            rejected.append({target_name:f"Package {target_name} inactive or archived: {devstat}"})
            return version_timeline, rejected, score_dd
    
    _warnings=[]
    for ii in range(5):
        if f"Development Status :: {ii}" in devstat:
            _warnings.append(f"Development Status :: {ii} for {target_name}: {devstat}")
            break  
    
    #
    # SCORE DATA SOURCE OPEN SSF
    #
    score_dd=securityscorecards_api_get_package_score(target_name, pypi_info_project_urls, _config['MARK_SCORECARD_SCORE_BELOW']) 
    
    if score_dd['package_score']< _config['MARK_SCORECARD_SCORE_BELOW']:  
        _warnings.append(f"Low score for {target_name}: {score_dd['package_score']} < {_config['MARK_SCORECARD_SCORE_BELOW']}") 
        if 'WARNING' in score_dd :
            _warnings.append(score_dd['WARNING'] ) 
    
    now = datetime.now(timezone.utc)   
    
    #
    # VERIFICATION DATA SOURCE GOOGLE DEPS DEV
    #
    google_data = api_deps_dev_get_deps_dev_versions(target_name) 
    if 'err' in google_data:  
        _warnings.append(f"Failed to get additional deps.dev info for package {target_name}, {google_data['err']}"  )        
        google_data = None  
        
    _notes=[]
     
    _attempts=0 
    for ddv in selected_versions:     
        version=ddv['version']
        files=ddv['release']  
        version_wheels=ddv['version_wheels']
        upload_time_str=ddv['upload_time_str']
        upload_date=ddv['upload_date'] 
        
        age=ddv['age_days']
        
        tmpdd={    "name":target_name, "version": version, "score":score_dd, 'NOTE':_notes, 'status':devstat}
        tmpdd["age_days"]={'PYPI':ddv['age_days']} 
        tmpdd["upload_date"]=upload_time_str
        tmpdd['wheels']=version_wheels  
        tmpdd['WARNINGS']=[]
        
        if 'warning' in ddv:  
            tmpdd['WARNINGS'].append(ddv['warning'])
        else:
            tmpdd['NOTE'].append(ddv['VULNERABILITIES'])
        
        tmpdd['local_file_paths']=[] 
        if ddv.get('accept_target_version') : #'accept_target_version' in ddv and 
            tmpdd['accept_target_version']=True  
        
        if google_data is not None:
            google_version=normalize_to_3_segments(version)  
            if google_version not in google_data:
                tmpdd["age_days"]['DEPS.DEV']= f"Failed to get age_days for {target_name} {google_version} from deps.dev" 
                tmpdd['WARNINGS'].append( tmpdd["age_days"]['DEPS.DEV']  )  
            else:
                if google_data[google_version]['isDeprecated']:  
                    tmpdd['WARNINGS'].append( f"{target_name} {version} isDeprecated"  )  
                if 'age_days' in google_data[google_version]:   
                    _dt=abs( (google_data[google_version]['published_at'] - upload_date ).total_seconds() )
                    
                    _tmp=f"dt = {round(_dt/86400,3)} days, same day? {_dt<12*3600}, google date {google_data[google_version]['publishedAt']} vs pypi {upload_time_str} " 
                 
                    tmpdd["age_days"]['DEPS.DEV']= _tmp 
                    
                    if abs( google_data[google_version]['age_days']-age )>1 :
                        tmpdd['WARNINGS'].append(f"AGE MISMATCH {target_name} version {version}, PYPI age {age}, {upload_time_str}  vs Google {google_data[google_version]['age_days']}, {google_data[google_version]['publishedAt']}" )
        
        else:
            tmpdd['WARNINGS'].append( f"Failed to get deps.dev info for {target_name} (used to confirm age and check if depracated "  ) 
            tmpdd["age_days"]['DEPS.DEV']= f"Failed to get deps.dev info for {target_name} (used to confirm age and check if depracated " 
            
        if _attempts>=max_att: 
            rejected.append({version:f"MAX_ATTEMPTS reached: {max_att} for {target_name} - try increasing the config param 'MAX_ATTEMPTS' or update --minage "}) 
            break 
            
        _attempts+=1   
        _tmpstr=f"======= Veryfing package {target_name} version {version} attempt {_attempts} ======="
        rprint(f"\n\n[green] {_tmpstr.upper()} [/]" )

            
        tf, xx=verify_package_version(target_name, version,  tmpdd , main_package , _config) # tmpdd['accept_target_version']=True
        
        if 'dependency_rejected' in xx and xx['dependency_rejected']:
            rejected.append({'dependency_rejected':    xx['dependency_rejected']}) 
        
        
        if 'accept_target_version' in tmpdd and tmpdd['accept_target_version']: #tmpdd['accept_target_version']=
            if tf: 
                tmpdd=xx 
                tmpdd['WARNINGS']+= _warnings 
                tmpdd['WARNINGS'].append(f"EXCEPTION ACCEPTED based on user input or argument rules {_config['ACCEPT_EXCEPTIONS']} = ONLY REJECTING ON HASH MISMATCH!") 
                if _attempts>1:
                    tmpdd['NOTE'].append( f"Package {target_name} version {version} selected in {_attempts} attempt"  )
                return [tmpdd], rejected, score_dd 
                
            rejected.append( { version: xx  } )      
            return [ ], rejected, score_dd # no other version take - return if error 
            
        if tf:  
            xx['WARNINGS']+= _warnings 
                
            if _attempts>1:
                xx['NOTE'].append( f"Package {target_name} version {version} selected in {_attempts} attempt"  ) 
            version_timeline=[xx]  
            return version_timeline, rejected, score_dd 
        else: 
            rejected.append({ version: xx  }) 
            
        if  main_package : # only break on main for 1st attempt if no dependencies, continue ATTEMPTS on dependency  
            if 'exit on dependency' in xx:
                break 
        
    return version_timeline, rejected, score_dd
 
   
   
def check_user_accepted_exceptions(target_name,version, version_wheels,_config):
    accept_target_version=False
    if 'ACCEPT_EXCEPTIONS' in _config: # and : 
        version_wheels_tmp={}
        for hi in _config['ACCEPT_EXCEPTIONS']['hashes']:
            for kw,vw in version_wheels.items(): 
                if hi==vw['sha256']:
                    version_wheels_tmp[kw]=vw # limiting to the 1 selected - can generate none result if not the proper hash/os hash wheel 
                    accept_target_version=True
                    break 
            if accept_target_version:
                version_wheels=version_wheels_tmp 
                break 
        if not accept_target_version:
            for pn,vv in _config['ACCEPT_EXCEPTIONS']['versions'].items():
                if pn==target_name and vv==version:
                    accept_target_version=True 
                    break 
    return accept_target_version, version_wheels


 
def analyze_dependency(will_download,collecting_versions, _config): 
    _rejected=[]
    dependency_summary=[]  
    install_replace=[]
    wi_name=''
    for ii,wi  in enumerate(will_download):
        if ii==0: 
            continue 
            
        ddnv=parse_wheel_filename(wi)  
        if 'err' in ddnv or  ddnv['name'] not in collecting_versions: # ensure consistency 
            return [{'err':f"[analyze_dependency] Unexpected error parsing file name for {wi} : {ddnv} not in collecting_versions {collecting_versions}"}], [], []    
        
        wi_name=ddnv['name']
        wi_version=ddnv['version'] 
        
        wi_versions, rejected, score_dd =pypi_filter_versions_age(wi_name, False,  collecting_versions[wi_name.lower() ], _config )
        
        if len(wi_versions)==0: 
            return [{'err':f"Rejected on {wi_name} reason {rejected}"}], [], [] 
        
        if len(rejected):
            _rejected.append({wi_name:rejected})
            
        if     wi_versions[0]['version']!=wi_version:
            install_replace.append({'name':wi_name, 'version':wi_versions[0]['version'], 'was':wi }  ) 
            wi_version=wi_versions[0]['version']
        
        x=wi_versions[0]
        x['name']=wi_name
        x['score']=score_dd 
        
        warnings=x['WARNINGS'] # warnings for subpackage 
        if score_dd['package_score']< _config['MARK_SCORECARD_SCORE_BELOW']:   
            if 'WARNING' in score_dd : 
                warnings.append({'score_comment':score_dd['WARNING']} )  
            
        if x['age_days']['PYPI']< _config['MIN_AGE_DAYS']:  
            warnings.append({'low_age':x['age_days']['PYPI'], 'name':wi_name, 'version':wi_version}  )
            
        if len(warnings )>0: 
            x['WARNINGS']=warnings
        
        dependency_summary.append(x) 
        
    return dependency_summary, install_replace,   _rejected 




def _virus_total_summary(target_name, version, test_sha256 , tmpdd,  _config):    
  
    r=get_vt_report(test_sha256 ,  _config) 
    
    _file=list(tmpdd['wheels'].keys())[0]
    
    _is_exception='accept_target_version' in tmpdd and tmpdd['accept_target_version']
    
    if _is_exception and 'err' in r :
        tmpdd['WARNINGS'].append(f"No Virus Total data for {_file} !!! : {r}" )
    else:
        if not _is_exception and   r['malicious']>0:  
            return False,  f"MALWARE MARKED VIRUS TOTAL: {target_name} version {version} rejected - Virus Total marked malicious: {r} test_sha256 {test_sha256} - if this is false positive - review it and add to exception rules " 

        elif r['trust %']<100: 
            tmpdd['WARNINGS'].append(f"Virus Total trust<100% {r}"  )
             
        if r['first_submission_days_ago'] <tmpdd['age_days']['PYPI']*0.1:
            tmpdd['WARNINGS'].append(f"[!!] Virust Total {_file} first submitted MUCH LATER then package published, package age {tmpdd['age_days']['PYPI']} but Virust Total first submitted {r['first_submission_days_ago']} days ago"  )
        elif r['first_submission_days_ago']>tmpdd['age_days']['PYPI']+1:
            tmpdd['WARNINGS'].append(f"[!!] Very strange: Virust Total {_file} first submitted [!]BEFORE {r['first_submission_date']}[!] package published ??  {tmpdd['upload_date']}  "  )
        
        elif r['first_submission_days_ago']+1 <tmpdd['age_days']['PYPI']*0.99:
            tmpdd['WARNINGS'].append(f"Virust Total {_file} first submitted later then package published, package age {tmpdd['age_days']['PYPI']} but Virust Total first submitted {r['first_submission_days_ago']} days ago"  )
                        
        tmpdd['sha256_confirmed1']=f"[green]Virus Total recognized sha256 for this file first submitted {r['first_submission_days_ago']} days ago[/]"     
        
        if not _is_exception  and tmpdd['WARNINGS'] and tmpdd['WARNINGS'][-1].startswith('[!!] V'):  
            return False,  tmpdd['WARNINGS'][-1] 
    
        first_submission_dt = datetime.strptime( r['first_submission_date'],"%Y-%m-%dT%H:%M:%Sz")
        pypi_submitted_dt=datetime.strptime( tmpdd['upload_date'],"%Y-%m-%dT%H:%M:%S.%fZ")
        _dt=abs( (first_submission_dt- pypi_submitted_dt ).total_seconds() ) 
        _tmp=f"dt = {round(_dt/86400,3)} days, submitted same day? {_dt<12*3600}, Virus Total submitted {r['first_submission_date']} vs pypi {tmpdd['upload_date']} "
        tmpdd["age_days"]['Virus Total wheel'] = _tmp
    
        if 'NOTE' in r:
            tmpdd['NOTE'].append( f"For target_name {target_name}, version {version}: {r['NOTE']}" )
    
    return True, ''
 
 

def verify_package_version(target_name, version,  tmpdd, is_main_pakage, _config): 

    #
    # PIP DRY RUN  - resolve dependencies 
    #
    
    will_download, already_satisfied, blocking   , ddstr, collecting_versions, notif= None, None, None, None, None , None 
    _file='None' 
    will_download, already_satisfied, blocking   , ddstr, collecting_versions, notif = pip_dry_install_get_report(target_name,version,  _config) 
    if not will_download:  
        if already_satisfied:
            return False,  f"All requirements already satisfied - nothing to install from pip: {already_satisfied}"  
        return False,  f"Unexpected error - nothing to install from pip ? {ddstr}"  
    _file= will_download[0]   

         
    if notif   :
        tmpdd['NOTE'].extend( notif )  
        
    if  blocking : 
        return False,  f"Unexpected error - blocking from pip: {blocking}"  
        
    if  _file not in tmpdd['wheels']:  
        return False,  f"Unexpected error - wheels recognized not maching that downloaded by pip: {tmpdd['wheels']} vs {_file}" 
     
    
    
    test_sha256=tmpdd['wheels'][_file]['sha256'] 
    tmpdd['wheels']={_file:tmpdd['wheels'][_file]} #ensure only 1  
    
    #
    # FOR RESOLVED MAIN VERSION CHECK THE WHEEL OK ON VIRUS TOTAL
    #            
    tf, msg = _virus_total_summary(target_name, version, test_sha256 , tmpdd,  _config)
    
    if not tf:
        return tf, msg
        
        
    res, msg, _hash=download_wheel_verify_hash(target_name, version, test_sha256, _config)
        
    if not res: 
        return False, f"[red]DECLARED FILE HASH NOT MATCHING DOWNLOADED {target_name} version {version} rejected - wheel hash mismatch: {msg}\nexpected {test_sha256}\nreceived {_hash} [/]"  
    else: 
        # update version with res['version'] from pip eg 25.0.0 to 25.0 ...
        tmpdd['version']=res['version']
        tmpdd['sha256_confirmed2']=f"[green]Checked downloaded file {msg} SHA256 {_hash} MATCHING DECLARED ONE[/]" #{test_sha256}
    
    tmpdd['local_file_paths'].append(msg)  
    
    
    if is_main_pakage:
        if already_satisfied:
            tmpdd['NOTE'].append( f"Requirements already satisfied: {len(already_satisfied)}  \n" + '\n'.join(already_satisfied)  )
    
        tmpdd['dependency_summary']=[]    
        tmpdd['dependency_rejected']=[]  
        if len(will_download)>1: # only for main package   
            print("\nAnalyzing dependencies\n")   
        
            _local_config=_config.copy()
            
            change_days_limit=min(_config['MIN_AGE_DAYS'], tmpdd["age_days"]['PYPI'] )
            if change_days_limit!=_config['MIN_AGE_DAYS']:
                tmpdd['NOTE'].append(f"Updated lower age limit for dependencies - to match main package age {_config['MIN_AGE_DAYS']} to {change_days_limit} ")
                _local_config['MIN_AGE_DAYS']=change_days_limit  
             
            if already_satisfied:
                oprint(already_satisfied,"Some dependencies already satisfied")    
                
            dependency_summary, install_replace, rejected = analyze_dependency(will_download, collecting_versions, _local_config)
            
            for sp in dependency_summary: 
                if 'WARNINGS' in sp:  
                    for spi in sp['WARNINGS']:
                        tmpdd['WARNINGS'].append(f"[DEPENDENCEY] {spi}")
                if 'NOTE' in sp:  
                    for spi in sp['NOTE']:
                        tmpdd['NOTE'].append(f"[DEPENDENCEY] {spi}")
                if 'local_file_paths' in sp:
                    tmpdd['local_file_paths'].extend(sp['local_file_paths']) 
            
            tmpdd['dependency_summary']=dependency_summary    
            tmpdd['dependency_rejected']=rejected  
            
            if len(dependency_summary)>0 and 'err' in dependency_summary[0]: 
                return False, f"{target_name} version {version} rejected - exit on dependency: {dependency_summary[0]}, rejected {rejected} " 
            
    return True, tmpdd





 