# google apis 
# 1. double check package info - separate source to pypi 
# 2. vulnerabilities recognition normalize_to_3_segments

from .pypi_api import * 



# versions are messy sotmiems just 5.0 but google api requires 5.0.0
def normalize_to_3_segments(version_str): 

    if is_packaging_missing:
        segments = parse_version(version_str) #tuple (,,)
        _tmp=version_str.split('.')
        for ii, _t in enumerate(_tmp):
            if _t!=str(segments[ii]): # error mismatch  
                return 'error'
        return ".".join(map(str, segments)) 
        
    version_str=version_str.strip() 
    segments = version_str.split('.') #list(v.release)
    _ls=len(segments)
    if _ls>=3:
        return version_str
       
    pre_release = ''
    try:
        match = re.match(r"^([0-9.]+)([a-zA-Z].*)", version_str) 
        if match : 
            v = parse_version(match.group(1)) 
            segments = list(v.release)
            pre_release = match.group(2) or '' 
    except Exception:
        pass 
    
    for ii in range(3-_ls):
        segments.append(0)
        
    return ".".join(map(str, segments)) + pre_release
        
        
        
        

# todo - simplify remove version  from output    
def osv_dev_api_get_vulnerabilities(package_name, version , timeout=30):

    vuln_counter={version :[] } # changed from list to single str 
    bad_list=[]
    unknown_list=[] 
    # return {'err':f'test'},  bad_list ,  unknown_list 
    
    ver=normalize_to_3_segments(version )
    if ver=='error':
        return {'err':f'Could not match google version for {version} -> {ver} at osv_dev_api_get_vulnerabilities'},  bad_list ,  unknown_list 
    
    
    """Query OSV.dev for vulnerabilities in a specific package version."""
    url = "https://api.osv.dev/v1/query"
    payload = {
        "version": ver,  
        "package": {"name": package_name, "ecosystem": "PyPI"}
    } 
    
    rdd=req_http('POST', url, json=payload, retry_times=1, retry_wait=0.2)
    
    if 'err' in rdd:  
        return rdd,  bad_list ,  unknown_list 
    
    resp_dd = rdd['json']
    
    if 'vulns'  in resp_dd: # if no vulns found - but beware if version actually exists!   
        for el in resp_dd['vulns']: # summary, details 
            dinit={'id':el['id'], 'aliases':','.join(el['aliases']), 'score':'unknown', 'summary':el.get('summary','') }
            if 'severity' not in el:
                unknown_list.append(dinit) 
            else: # get the worst severity note :
                for ii, si in enumerate(el['severity']): # severity: [ {type, score} ]
                    _id, _m=is_danger(si['score'] )
                    dinit['score']=si['score'] 
                    if _id : 
                        dinit['severity']='DANGER'
                        bad_list.append(dinit.copy())
                        dinit['reason']=_m
                        break 
                    else:
                        dinit['severity']='moderate' 
                         
            vuln_counter[version ].append(dinit)  
    
    return vuln_counter,  bad_list ,  unknown_list 




# this simplified for already installed packages - checking if any requires update to fix vulnerabilities
def audit_env(selected=None): #  arg ([{name:, version},])
    d=[]  
    if selected:
        sp=is_package_installed(selected ) #{'is_package_installed':True, 'is_version_installed':True, 'version_installed':x }
        if not sp['is_package_installed']:
            return {'err': f"Package {selected} is not installed in current env!" }
            
        d=[{'name':selected, 'version':sp['version_installed'] } ]
    else:
        d=installed_packages()
    
    now = datetime.now(timezone.utc)    
    
    analyzed=len(d)
    maxiter=3
    zero_v=0
    bad_v=[]
    unknown=[]
    moderate=[]
    print(f"Analyzing vulnerabilities",  flush=True)
    while len(d)>0 and maxiter:
        retry=[]
        maxiter-=1
        for ii, el in enumerate(d):  
                
            name=el['name']
            version=el['version']  
            print(f"\t{ii+1}/{len(d)} {name}=={version}",  flush=True)
            a,b,c=osv_dev_api_get_vulnerabilities(name, version , timeout=30) 
            
            if 'err' in a :
                if a.get('retry', False) :
                    retry.append(el)
                else:
                    print(f"\nUnexpected error - No PYPI data for package {el} ??\n{a}")
                    return 
                
            elif len( a[version] )==0: 
                zero_v+=1
            else:
                el['summary']=', '.join([f"({ai['score']}) = {ai['summary']}" for ai in a[version] ])
                _bad_or_unknown_cc=len(b)+len(c)
                _moderate_cc=len(a[version])-_bad_or_unknown_cc
                print( f"\n ! [{name} {version}] Found vulnerabilities ({len(b)} bad, {len(c)} unknown, {_moderate_cc} moderate) : {el['summary']}\n")
                if b: 
                    bad_v.append(el)
                elif c:
                    unknown.append(el) 
                else: 
                    moderate.append(el) 
        if     retry:
            print(f"\n Left to retry {len(retry)} / {len(d)}")    
        d=retry    
    
    def _suggest_update(name, vers):
        pydd=pypi_api_get_package_data(name, vers) 
        suggested_update_to={} #[]  
        if "vulnerabilities" in pydd : 
            for vi in pydd["vulnerabilities"]: 
                for fix in vi["fixed_in"]:
                    if fix not in suggested_update_to:
                        pdv=pypi_api_get_package_data(name, fix) 
                        _, age = isoform_to_dt_age(now, pdv['releases'][fix][0]['upload_time_iso_8601'])
                        suggested_update_to[fix]={'age_days': age}
                    
        return suggested_update_to  
        
    print(f"\nAnalyzed {analyzed}, clean {zero_v}, bad {len(bad_v)}, moderate {len(moderate)}, unknown {len(unknown)}")
     
    _sum=[]
    for bi in  bad_v :
        bi['fixed_in']=_suggest_update( bi['name'], bi['version'] )  
        bi['type']=f"HIGH VULNERABILITY"
        _sum.append(bi)
        
    for bi in  unknown : 
        bi['fixed_in']=_suggest_update( bi['name'], bi['version'] )
        bi['type']=f"UNKNOWN LEVEL VULNERABILITY"
        _sum.append(bi)
        
    for bi in  moderate : 
        bi['fixed_in']=_suggest_update( bi['name'], bi['version'] )
        bi['type']=f"MODERATE VULNERABILITY"
        _sum.append(bi) 
    
    
    if d:
        print(f"Failed to analyze {len(d)}: {d}") 
        
    if _sum:
        oprint(_sum,'\n[red] VULNERABILITY FOUND in current environment[/]')  
        saved_dd=write_txt_file(f'env-audit.json', json.dumps(_sum, indent=4,  sort_keys=True) ,  overwrite=True) 
        saved_dd['next']=f"To try find, verify and install updates run: python -m pyrano --a env-audit.json" 
        return saved_dd
    else:
        rprint("\n[green]ZERO VULNERABILITIES FOUND![/]")
    
    return  {'msg': 'ZERO VULNERABILITIES FOUND!' }
        
        
        
# double check package info - separate source to pypi 
def api_deps_dev_get_deps_dev_versions(package_name, version=None):
    """Fetch version history from Google's deps.dev API.""" 
    versions = {}
    url = f"https://api.deps.dev/v3/systems/pypi/packages/{safe_url_args(package_name)}" 
    if version is not None:
        ver=normalize_to_3_segments(version)
        if ver=='error':
            return {'err':f'Could not match google version for {version} -> {ver} at api_deps_dev_get_deps_dev_versions'} 
            
        url = f"https://api.deps.dev/v3/systems/pypi/packages/{safe_url_args(package_name)}/versions/{safe_url_args(ver)}"  
            
    rdd=req_http('GET', url, retry_times=1, retry_wait=0.5 )
    
    if 'err' in rdd:  
        return rdd  
        

    now = datetime.now(timezone.utc) 
    
    data = rdd['json'] 
        
    for v in data.get('versions', []) if version is None else [data]:  
        
        vv=v.get('versionKey', {}).get('version')
        if vv is None:
            continue
        pa=v.get('publishedAt')  # ISO format    
        if pa is None:
            continue
        try: # xd=datetime.fromisoformat(pa.replace('Z', '+00:00'))    
            xd=datetime.fromisoformat(pa.replace('Z', '+00:00'))    # age = (now - xd).days #
            age=int( round( (now - xd).total_seconds() / 86400 ,0) )
            versions[vv]= {  "published_at":     xd #.astimezone(timezone.utc)
                            , 'publishedAt': pa
                            , 'age_days':age
                            , 'isDeprecated':v.get('isDeprecated') 
                    }
        except Exception:
            print(f"[ERR] Querying deps.dev for {package_name} bad date {pa}")
            continue 
    
    if len(versions)==0:
        return {'err':f"UNRECOGNIZED PACKAGE? Empty google response for url {url}"}
    
    return versions    
    


def get_metric(vector, key): 
    match = re.search(rf'(?<![A-Z]){re.escape(key)}:([A-Za-z0-9.]+)', vector) 
    return match.group(1) if match else None





def is_danger(cvss_vector):
    """
    Returns (is_dangerous, reason)
    Handles CVSS v3.x vectors: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H
    """
    # detect version
    is_v3 = cvss_vector.startswith("CVSS:3")
    is_v4 = cvss_vector.startswith("CVSS:4")

    if is_v3:
        scope     = get_metric(cvss_vector, "S")   # C=Changed, U=Unchanged
        conf      = get_metric(cvss_vector, "C")   # H/M/L
        integ     = get_metric(cvss_vector, "I")   # H/M/L
        # avail     = get_metric(cvss_vector, "A")   # H/M/L - not needed by itself 
        attack_v  = get_metric(cvss_vector, "AV")  # N/A/L/P
        priv_req  = get_metric(cvss_vector, "PR")  # N/L/H
        user_int  = get_metric(cvss_vector, "UI")  # N/R

        high_impact = conf == "H" or integ == "H" #or avail == "H"
        scope_changed = scope == "C"
        network_reachable = attack_v == "N"
        no_auth = priv_req == "N"
        no_interaction = user_int == "N"

        if scope_changed and high_impact:
            return True, "Scope breakout with high impact"

        if network_reachable and no_auth and no_interaction and high_impact:
            return True, "Remotely exploitable, no auth, no interaction, high impact"

        if integ == "H" and no_auth:
            return True, "Integrity compromised with no auth required"

        if conf == "H" and network_reachable:
            return True, "Remote confidentiality breach"

        return False, "No critical combination detected"

    elif is_v4:
        # v4 metric names differ - subsequent system impact
        sc = get_metric(cvss_vector, "SC")  # Subsequent Confidentiality
        si = get_metric(cvss_vector, "SI")  # Subsequent Integrity
        sa = get_metric(cvss_vector, "SA")  # Subsequent Availability
        vc = get_metric(cvss_vector, "VC")  # Vulnerable system Confidentiality
        vi = get_metric(cvss_vector, "VI")  # Vulnerable system Integrity
        
        av = get_metric(cvss_vector, "AV")
        pr = get_metric(cvss_vector, "PR")
        ui = get_metric(cvss_vector, "UI")

        high_subsequent = sc == "H" or si == "H" or sa == "H"
        high_direct = vc == "H" or vi == "H"

        if high_subsequent:
            return True, "High impact on subsequent/dependent systems"
            
        # 2. Vulnerable System Integrity (Modifying the package itself)
        if vi == "H" and (pr == "N" or pr == "L"):
            return True, "High integrity risk to the package"    
        
        # 3. Remote Data Theft (Confidentiality)
        if vc == "H" and av == "N" and ui == "N":
            return True, "Remote unauthenticated data exfiltration"
            
        if high_direct:
            return True, "High direct system impact"

        return False, "No critical combination detected"

    else:
        # unknown version, fail safe
        return True, "Unknown CVSS version, treating as dangerous"



