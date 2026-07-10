#  quotations for < <= etc ... python -m pyrano --l "requests<2.33.1"

from .io_supl import *
from .exam_package import * 

    

def init_package_exam(args_dd  ): 
    
    DEFAULT_CONFIG=args_dd['DEFAULT_CONFIG'] 
        
    if 'accept' in args_dd and len(args_dd['accept']['hashes']) + len(args_dd['accept']['versions'])>0:
        DEFAULT_CONFIG['ACCEPT_EXCEPTIONS']=args_dd['accept']
        oprint(args_dd['accept'],'[red]ADDED REQUESTED EXCEPTIONS !!![/]')
    
    if 'VIRUS_TOTAL_API_KEY' in args_dd:
        DEFAULT_CONFIG['VIRUS_TOTAL_API_KEY']=args_dd['VIRUS_TOTAL_API_KEY'].strip()    
    else:
        if 'VIRUS_TOTAL_API_KEY_FILE' in args_dd:
            DEFAULT_CONFIG['VIRUS_TOTAL_API_KEY_FILE']=args_dd['VIRUS_TOTAL_API_KEY_FILE'] 
    
        dd=read_file(DEFAULT_CONFIG['VIRUS_TOTAL_API_KEY_FILE'], dtype='txt', encoding="utf-8")
        if 'txt' not in dd: 
            no_vt=f"[!!!] Api key file missing {DEFAULT_CONFIG['VIRUS_TOTAL_API_KEY_FILE']} - cannot verify hash and check vulnerabilities. You can get free api key from Virus Total with 4 requests per minute limit - good enough. "  
             
            print(no_vt)
            return
        else:     
            DEFAULT_CONFIG['VIRUS_TOTAL_API_KEY']=dd['txt'].strip()    
            
    if 'VIRUS_TOTAL_API_KEY' not in DEFAULT_CONFIG or not DEFAULT_CONFIG['VIRUS_TOTAL_API_KEY']  :
        print(f"Missing Virus Total api key! {DEFAULT_CONFIG['VIRUS_TOTAL_API_KEY']} ")
        return    
    
    #
    # EXIT IF INSTALLED ?
    #
    target_name=args_dd['name']    
    _cmd=f"pyrano --a {target_name} --minage {DEFAULT_CONFIG['MIN_AGE_DAYS'] }"  
    _started={'name':args_dd['name'],   'min_age_days':  DEFAULT_CONFIG['MIN_AGE_DAYS']     } 
    
    if 'version' in args_dd:
        _started['version']=args_dd['version']['dep_str']
        _cmd=f"pyrano --a \"{args_dd['version']['dep_str']}\" "  

    if args_dd['action'] in ('analyze','analyze+install'):
        if args_dd['action']=='analyze+install':
            _cmd=_cmd.replace('--a','--ai')
        oprint(_started,f" STARTED CMD [green]{_cmd}[/]")
    #
    # recognition_and_typosquat 
    #
    ana=recognition_and_typosquat(target_name)     
    oprint(ana,'Step recognition_and_typosquat')
    target_name=ana['package_name_normalized'] 
    
    
    ddii=is_package_installed(target_name) #
    if ddii['is_package_installed'] and args_dd['action'] != 'list_versions':
        confirm = input(f"\nThe package {target_name} is already installed with version {ddii['version_installed']} - do you want to continue? y/n ?")
        if confirm.lower() != 'y':
            print('Analyzis cancelled' )
            return  
        
        clear_old_files(pattern=f"*-{target_name}*.*", days_old=-1)  
    
    
    #############################
    #   START MAIN EXAMINATION
    ##############################
    
    required_versions = None 
    if 'version' in args_dd:                             
        required_versions=args_dd['version'] #{     target_name.lower() :args_dd['version'] }
    
    if args_dd['action']== 'list_versions':
        list_ava_versions(target_name, required_versions , DEFAULT_CONFIG, True,  True )
        return
        
        
    version_timeline, rejected, score_dd  = pypi_filter_versions_age(target_name, True, required_versions=required_versions, _config=DEFAULT_CONFIG )
    
    
    #
    # SUMMARIES AND LOGS
    # 
    
    # oprint( args_dd)
    _rejected_file_path=f"{DEFAULT_CONFIG['main_dir']}/rejected-{target_name}.txt"
    if rejected : # save rejected only if not --ai 
        tmp=oprint(rejected, title='Rejected',  verbose=False, _sort_keys=False) 
        if 'analyze+install' != args_dd['action']: 
            dd_file_rej=write_txt_file(_rejected_file_path,tmp,overwrite =True)
            oprint( dd_file_rej, f'Rejected logs ({len(rejected)})' )  
    else: 
        print(f"\n Zero rejected packages/versions") 
    
    
    # rewrite warnings 
    for k,v in score_dd.items():
        if k=='WARNING' and v!='': 
            ana['WARNINGS'].append(v) 
        else: 
            ana[k]=v 
     
    if len(version_timeline)==0: 
        selected_rejected=rejected[:2] + rejected[-2:] if len(rejected)>=4 else rejected
        oprint(selected_rejected, f"\n [red]No version for {target_name} satisfies conditions - try opt --minage 30 or lower ...[/] ")
        _print_recog_rej(rejected) 
        return  
    else:
        if 'WARNINGS' in version_timeline[0]: 
            ana['WARNINGS'].extend(version_timeline[0]['WARNINGS'])   
    
    dependency_summary=version_timeline[0]['dependency_summary']
    
    _dependency_file_path=f"{DEFAULT_CONFIG['main_dir']}/dependency_summary-{target_name}.txt"
    if len(dependency_summary):
        tmp=oprint(dependency_summary , title='dependency_summary',  verbose=False, _sort_keys=False)
        if 'analyze+install'!=args_dd['action']: 
            dd_file_sub_sum=write_txt_file(_dependency_file_path,tmp,overwrite =True)
            oprint(dd_file_sub_sum , f'Dependency summary logs ({len(dependency_summary )})' )
    else: 
        print(f"\n Zero dependencies installation needed")
    
    install_summary={'main_package':{  
                                    'name':'','version':'','status':'','age_days':'','upload_date':'','score':'', 'sha256_confirmed1':'','sha256_confirmed2':'' 
                                    , 'url':'', 'size_mb':'', 'sha256':''   
                                    } 
                    }
    total_size=0
    main_sha256=''.join([v['sha256'] for k,v in version_timeline[0]['wheels'].items()  if 'sha256' in v]) 
      
    ord_keys=['name','version','status','age_days','upload_date','score', 'sha256_confirmed1','sha256_confirmed2' ,'wheels','local_file_paths', 'WARNINGS', 'NOTE' ]
     
    for k in ord_keys: 
        if k in ('dependency_summary','dependency_rejected'): 
            continue 
    
        if k=='wheels': # file sha256 and size 
            for k1,v1 in version_timeline[0][k].items(): 
                for k2,v2 in v1.items():
                    install_summary['main_package'][k2]=v2
                    if k2=='size_mb':
                        total_size+=v2
        elif k=='local_file_paths':
            install_summary['files_to_install']=[]
            for ii, li in enumerate(version_timeline[0][k]): 
                tmp={  } 
                
                if ii>0:
                    ii2=ii-1
                    for dk in ('name','version','status','age_days','upload_date','score', 'sha256_confirmed1','sha256_confirmed2'   , 'NOTE' ):
                        tmp[dk]=dependency_summary[ii2][dk]  
                    
                    for k1,v1 in dependency_summary[ii2]['wheels'].items(): # lopp actually expected iter 1 
                        if 'size_mb' in v1:
                            tmp['size_mb']=v1['size_mb']
                            total_size+=tmp['size_mb']
                        if 'sha256' in v1:
                            tmp['sha256']=v1['sha256']    
                    if len(dependency_summary[ii2]['WARNINGS'] )>0:
                        tmp['WARNINGS']=dependency_summary[ii2]['WARNINGS'] 
                else:
                    tmp['sha256']=main_sha256 
                tmp['local_file_path']=li
                install_summary['files_to_install'].append( tmp )
        else:        
            if k in ('WARNINGS', 'NOTE'):
                if version_timeline[0][k] :
                    install_summary['main_package'][k]= version_timeline[0][k] 
            else:   
                install_summary['main_package'][k]= version_timeline[0][k] 
    
    install_summary['total_size_mb']=round(total_size,3)
    
    if 'update_after_install' in args_dd:
        install_summary['update_after_install']=args_dd['update_after_install']
    
    oprint(install_summary,'Install summary')
    
    _print_recog_rej(rejected) 
     
    oprint(ana['WARNINGS'],'WARNINGS summary') 
     
    install_summary['WARNINGS_SUMMARY']=ana['WARNINGS']
    dtn=datetime.now(timezone.utc)+timedelta(hours=6)
    x=dtn.strftime('%Y-%m-%d %H:%M:%Sz')
    
    install_summary['valid_till']=x
        
    if 'analyze+install'==args_dd['action']: 
        confirm = input("Type y to install (y/n): ")
        if confirm != 'y':
            print('Installation cancelled' )
        else: 
            dd=is_package_installed( target_name  ) 
            if dd['is_package_installed']: 
                confirm = input(f"Package {target_name} version {dd['version_installed']} is already installed, type y to update it to the {install_summary['main_package']['version']} (y/n): ")
                if confirm != 'y':
                    print('Installation cancelled' )
                elif  pip_actual_install(install_summary, True  ):
                    return 
            elif pip_actual_install(install_summary, True  ):
                return     
        
    tmp=json.dumps(install_summary, indent=2) 
    _code=hash_str(install_summary['valid_till']) 
    _inst_fname=f"{DEFAULT_CONFIG['main_dir']}/install_summary-{target_name}=={version_timeline[0]['version'].replace('.','_')}-{_code[:6]}.txt"
    clear_old_files(pattern=f"install_summary-{target_name}*.txt" )
    oprint( write_txt_file(_inst_fname,tmp,overwrite =True), 'Install summary ready' ) 
    
    _sys_exec_name=Path(sys.executable).stem+' '

    rprint(f"\n[cyan] USE CODE {_code[:6]} TO INSTALL: python -m pyrano --i {_code[:6]}[/]\n".replace('python ', _sys_exec_name) )
    print(f" USE CMD TO REVIEW the INSTALL file: python -m pyrano --show {_inst_fname} \n".replace('python ', _sys_exec_name) )


 
def _print_recog_rej(rejected): 
    dd={}
    for ri in rejected:
        if type(ri)!=dict:
            continue 
        for k,v in ri.items(): 
            if k=='dependency_rejected':
                for sri in v:
                    for k2,v2 in sri.items(): 
                        for v2i in v2:
                            for k3,v3 in v2i.items():
                                if type(v3)==str and (v3.startswith('MALWARE') or v3.startswith('SUPPLY')):  
                                    dd[f"Dependency rejected {k2}"]=v2i
                                    
            elif type(v)==str and (v.startswith('Bad or unknown vulnerabilities') or v.startswith('MALWARE') or v.startswith('SUPPLY')  or v.startswith('[!!] V')  ): 
                dd[k]=v # removed   or v.startswith('All requirements already satisfied')
    if len(dd)>0:
        oprint(dd,f"\n RECOGNIZED REJECTION REASONS ")


def _create_examples():

    try: 
        _example_lines=['# example requirements','numpy==2.2.0','requests>=2.34.0 ']
        oprint( write_txt_file("example-requirements.txt", '\n'.join(_example_lines),overwrite=True ), f"Example 1 file for txt requirements processing demonstration") 
        _example_lines=['[project] ','dependencies = [','"requests >= 2.34.0", ', '"pandas", '   ,  '"rich",  '  , '"numpy!=2.3.5", ]'  ]
        oprint( write_txt_file("example-requirements2.toml", '\n'.join(_example_lines) ,overwrite=True), f"Example 2 file for toml requirements processing demonstration")  
        return True 
    except Exception:
        print(format_exc()) 
        return False 



def args_proc(): 
    
    _env=get_env_path() 
    if 'err' in _env:
        return _env  
    
    args_dd={}
    def _set_defaults():
        args_dd['DEFAULT_CONFIG']=load_config()
        args_dd['DEFAULT_CONFIG']['site_packages_path']    =_env['site_packages_path']  
    
    _set_defaults()    

    if 'err' in args_dd['DEFAULT_CONFIG']:
        return {'err':args_dd['DEFAULT_CONFIG']['err'] }
    
    clear_old_files() 
            
    parser = argparse.ArgumentParser() 
    
    parser.add_argument("--getpip", nargs='?',  default=None, const=True , help="download, verify and unpack pip to current venv, optionally with version --getpip 25.0.0 ")  
    
    parser.add_argument("--a", type=str, help="--a package-name or 'env-audit.json' or 'prepared*.json'")
    parser.add_argument("--ai", type=str, help="--ai package-name or 'env-audit.json' or 'prepared*.json' - instead creating log files will ask to install if all good")
    
    parser.add_argument("--l", type=str, help="--l package-name # used to list version/age, can use minage param or packagename==2.3.1")
    parser.add_argument("--show", type=str, help="--show file.txt # nice display json file ")
    
    parser.add_argument("--p", type=str, help="--p env or requirements-file.toml/txt # preparing requirements to analize ")
     
    parser.add_argument("--minage", type=str, help="min days, eg. --minage 180") 
    parser.add_argument("--attempts", type=str, help="overwrite default nr of attempts (can take longer time to finish - Virus Total limiter), eg. --attempts 11") 
    parser.add_argument("--accept", type=str, help="coma separated values eg.: asdf...hash,name==version,name2==version2")
    
    parser.add_argument("--i", type=str, help=" --i code eg. 'ffasdf': install summary file with code name last 6 chars ")
    parser.add_argument("--update", action="store_true", help=" force update even if any package version is installed ")
    
    parser.add_argument("--h", type=str, help=" '--h file-path': calculate file hash ")
    
    parser.add_argument("--clearlogs", action="store_true", help="delete txt and json result files")
    parser.add_argument("--clearcache", type=str, help="delete cache files older then N days: --clearcache")
    
    parser.add_argument("--createexample", action="store_true", help="example requirements for demo")
    parser.add_argument("--test", nargs='?', type=str, const=True,  default=None, help=" --test opt ")
    # parser.add_argument("--vtapikey", type=str , help="api key string")
    # parser.add_argument("--vtapikeyfile", type=str , help="api key file path containing key string")
    
    try:
        args = parser.parse_args()
    except Exception as e: 
        return {'err':str(e) }
    
    
    def _if_update_age_range(): # minage or attempts param overwrite 
        if args.minage:
            try:
                args_dd['DEFAULT_CONFIG']['MIN_AGE_DAYS']=int(args.minage) 
            except Exception: 
                return {'err':f"Bad --minage option value '{args.minage}' got error: {format_exc()}"} 
        if args.attempts:
            try:
                args_dd['DEFAULT_CONFIG']['MAX_ATTEMPTS']=int(args.attempts) 
            except Exception: 
                return {'err':f"Bad --attempts option value '{args.attempts}' got error: {format_exc()}"} 
        return args_dd
        
    def _if_exceptions():    
        if args.accept: 
            args_dd['accept']={'hashes':[], 'versions':{}}
            spl=args.accept.split(',')
            for s in spl:
                try:
                    if '==' in s:
                        s2=s.split('==')
                        args_dd['accept']['versions'][s2[0]]=s2[1]
                    else:
                        args_dd['accept']['hashes'].append( s )
                        
                except:
                    return {'err':f"bad arg value for accept: {args.accept}"}
        return args_dd
        
        
    if args.createexample: 
        args_dd['action']='createexample'
        _create_examples()
    
    elif args.a or args.ai: # analize requirement or processed requirement file 
                
        args_dd['action']='analyze' if  args.a else 'analyze+install'
        
    
        args.a=args.a or args.ai
        if  args.a[-1]=='"' and args.a[0]=='"' or args.a[-1]=="'" and args.a[0]=="'" : # to allow package>=2.3.1
            args.a=args.a[1:-1]  
    
        x= args.a.split(':') 
        _x0_low=x[0].lower()
        _opt_to_match=[]
        if _x0_low.endswith('.json'):
            if not _x0_low.startswith('prepared-requirements') and not _x0_low.startswith('env-audit'):
                return {'err':f"Bad json file input - expected [current dir!] file starting 'prepared-requirements*' or 'env-audit' ! " }
        
            _take=0
            _version=None
            if len(x)>1: # analyze first one 
                _take=x[1].lower()
                if '==' in _take:
                    _take, _version =_take.split('==',1)
                
            cfdd=read_json_file(x[0]) 
            if 'err' in cfdd: 
                return cfdd
            elif len(cfdd['content'])==0:
                return {'err':f"Empty file? {cfdd['content']} "} 
         
            args_dd['update_after_install']=x[0] 
            if x[0]=='env-audit.json':
            
                cfdd['content'] = update_audit_env()
                if 'err' in cfdd['content']:
                    return {'err':cfdd['content'] }
                    
                for ii, li in enumerate(cfdd['content']): 
                    oprint(li,f"\n Analyzing env-audit.json requirement ")
                
                    _opt_to_match.append(li['name'])
                    if _take==0 or li['name'].lower()==_take:
                        if not li['fixed_in']:
                            _msg=f"This package vulnerabilities got no fix yet: {li['name']} "
                            if _take!=0:                            
                                return {'err':_msg}  
                            print(f"{_msg} - trying next one... ")
                            
                        args_dd['name']=li['name'] 
                        
                        if _version :
                            if _version in li['fixed_in']: 
                                args_dd['version']=parse_dependency(f"{li['name']}=={_version}" ) 
                            else:
                                return {'err':f"Bad version selected for {li['name'] } == {_version} not in {li['fixed_in']}"} 
                                
                        else:   # if 1 take it else user select 
                            sorted_versions=list(li['fixed_in'].keys())[-1]
                            if len(li['fixed_in'])>1:
                                for select_version in li['fixed_in']:  # list_ava_versions(target_name, required_versions=None, _config=None,  main_package=False, verbose=False )
                                
                                    inp=input(f"\n[cyan] Select version, one of {list(li['fixed_in'].keys())} or 'q' for quit [/]\n")
                                    oprint( li['fixed_in'], 'Fixed in' )
                                    if inp in  li['fixed_in']: 
                                        sorted_versions=inp 
                                        break 
                                    elif inp=='q':
                                        return {'quit':True}
                                args_dd['version']=parse_dependency(f"{li['name']}=={sorted_versions }" )   # simplified to max 
                            else:
                                args_dd['version']=parse_dependency(f"{li['name']}>={sorted_versions }" )   # simplified to max  
                                tmpint=int(li['fixed_in'][sorted_versions]['age_days']) -1
                                x=input(f"This action requires to set min age days to {tmpint} - continue? [y/n]? ")
                                if x=='n':
                                    continue
                                args_dd['DEFAULT_CONFIG']['MIN_AGE_DAYS']=tmpint  
                            
                        rprint(f"\n [cyan]# Trying {li['name']}=={sorted_versions }  [/]\n") 
                        break  
                        
            elif x[0].startswith('prepared-requirements-'):
            
                cfdd['content'] = update_parsed_req_file(x[0])
                
                if 'A. to install' not in cfdd['content']:
                    return {'err':f"Bad file {x[0]} content - missing 'A. to install' key? {cfdd['content']} "}
                else: 
                    for ii, li in enumerate(cfdd['content']['A. to install']): 
                        _opt_to_match.append(li['name'])
                        if _take==0 or _take == li['name'].lower() :
                            args_dd['name']=li['name'] 
                            args_dd['version']=parse_dependency(li['requirement'] )  
                            break  
                            
            else:
                return {'err':f"Bad file {x[0]} name should be env-audit.json or prepared-requirements-*.json "}
                        
            if 'name' not in args_dd:
                args_dd['err']=f"Provided argument '{_take}' didn't match any package name in '{x[0]}': {_opt_to_match}..."
            elif 'version' in args_dd and 'err' in args_dd['version']:
                return args_dd['version'] 
           
        else:  #not file 
        
            # simplification for packaging init:
            _simple=True
            for t in ('<', '>', '!=', ','):
                if t in args.a:
                    _simple=False 
                    break 
            
            if _simple:
                args_dd['name']=args.a #canonicalize_name( args.a )
                if '==' in args.a:
                    tmp=args_dd['name'].split('==')
                    args_dd['name']=tmp[0] 
                    args_dd['version']={ "name": tmp[0],  
                                        "test_fun":lambda x: x== tmp[1] ,
                                        "versions": [{'operator':'==', 'version':tmp[1]}],  
                                        "dep_str":args.a,
                                        "exact1": True
                                    }  
            else: 
                dda=parse_dependency(args.a )  
                
                if 'err' in dda:
                    return dda
                
                args_dd['name']=dda['name'] #args.a 
                if dda['versions']:  
                    args_dd['version']=dda   
                    
        # EXCEPTION NEEDED IF name == pip to run separate path not --a or --ai 
        
        for opt_args_fun in (_if_exceptions, _if_update_age_range): 
            _if=opt_args_fun()
            if 'err' in _if:
                return _if 
                
        # adding final exception from main arg!  
        if 'version' in args_dd and args_dd['version']["exact1"]:
            if 'accept' not in args_dd:
                args_dd['accept']={'hashes':[], 'versions':{  }  }
            elif 'versions' not in args_dd['accept']:
                args_dd['accept']['versions'] = {}
            args_dd['accept']['versions'][args_dd['name']] = str( args_dd['version']["versions"][0]['version'] )
            if args_dd['name']=='pip': 
                args_dd['DEFAULT_CONFIG']['pipversion']= args_dd['accept']['versions'][args_dd['name']]
        
        # oprint(args_dd,'args_dd')
        if args_dd['name']=='pip':
            args_dd['action']='getpip'    
            if not args_dd['DEFAULT_CONFIG'].get('pipversion'):
                args_dd['DEFAULT_CONFIG']['pipversion'] = str( args_dd['version']["versions"][0]['version'] )
             
            
    elif args.getpip: 
        _if=_if_update_age_range()
        if 'err' in _if:
            return _if 
        args_dd['action']='getpip'  
        if type(args.getpip)==str: 
            args_dd['DEFAULT_CONFIG']['pipversion']=args.getpip 
        
    
    elif args.l :
    
        args_dd['action']='list_versions'
        if  args.l[-1] in('"',args.l[0] ): # to allow package>=2.3.1
            args.l=args.l[1:-1] 
        dda=parse_dependency(args.l )      
            
        if 'err' in dda:
            return dda      
                
        args_dd['name']=dda['name']  
        
        if dda['versions']:  
            args_dd['version']=dda #
            if dda['exact1']:  
                args_dd['accept']={'hashes':[], 'versions':{dda['name']: str(dda['versions'][0]['version']) }} 
        
        for opt_args_fun in (_if_exceptions, _if_update_age_range): 
            _if=opt_args_fun()
            if 'err' in _if:
                return _if 
            
    elif args.p: # process env or requirement file  
        
        if  args.p[-1]=='"' and args.p[0]=='"' or args.p[-1]=="'" and args.p[0]=="'" : # to allow package>=2.3.1
            args.p=args.p[1:-1] 
            
        _aa=args.p.lower()
        if _aa=='env': # special case env audit   
            args_dd = audit_env( ) 
            args_dd['action']=f" Analyzed current environment " 
            _set_defaults()
            return args_dd
        elif not _aa.endswith('.toml') : # .txt or .in
            args_dd = analyze_requirements_file(args.p, _recur=False )
            args_dd['action']=f" Prepared requirement file {args.p} " 
            _set_defaults()
            return args_dd
        elif _aa.endswith('.toml') : 
            args_dd = extract_toml_dependencies(args.p) 
            args_dd['action']=f" Prepared requirement file {args.p} "
            _set_defaults()
            return args_dd     
                
    elif args.i:     
        args_dd['action']='install'            
        args_dd['code']=args.i         
        args_dd['update']=args.update 
    elif args.h:     
        args_dd['action']='hash_file' 
        args_dd['file_path']=args.h 
    elif args.clearlogs:
        args_dd['action']='clear_logs'     
        
    elif args.clearcache:
        args_dd['action']='clear_cache'    
        try: 
            args_dd['clear_cache']=int(args.clearcache)  
        except Exception:
            print(f"\nBad argument {args.clearcache} for --clearcache: int expected to clear file older then N days") 
        
    elif args.show: 
        args_dd = read_json_file( args.show )
        args_dd['action']=f'File { args.show} content' 
    elif args.test:  
        args_dd['action']='test'
        args_dd['opt']='' if args.test==True else args.test 
    
    return args_dd   
    


def check_basics(ap):

    _sys_exec_name=Path(sys.executable).stem+' '
    if ap['action'] == 'getpip' :      
        get_pip( ap['DEFAULT_CONFIG'], min_age=ap['DEFAULT_CONFIG']['MIN_AGE_DAYS'], verify_fun= get_vt_report, vuln_verif_fun=osv_dev_api_get_vulnerabilities)  
        if ap.get('update_after_install')=='env-audit.json':
            update_audit_env() 
        
        return False 
    elif not has_pip(ap['DEFAULT_CONFIG']["site_packages_path"]) : 
        tmps='python -m pyrano --getpip --minage 30'.replace('python ',_sys_exec_name)
        print(f"\n ======= MUST INSTALL PIP FIRST, RUN '{tmps}' ")    
        return False  
    elif is_packaging_missing and ap.get('name') !=  'packaging':
        if ap.get('action')=='install':
            dd=load_install_code( ap.get('code') )
            if 'install_summary-packaging' in dd.get('install_file',''): 
                return True   
            
        tmps='python -m pyrano --ai packaging --minage 30'.replace('python ',_sys_exec_name)
        print(f"\n ======= MUST GET VERIFY AND INSTALL packaging module FIRST, RUN '{tmps}' ")     
        return False 
        
    return True  
    
    


def testing(opt=''):
    if not is_venv():
        print(f"Environment not active - first create/activate env!")
        return 

    tt={ 
        
        "l0":{'cmd':'python -m pyrano --l numpy ', 'description':'List numpy versions - run before pip or packaging installed to get warning.' } ,  
    
        "l1":{'cmd':'python -m pyrano --l numpy --minage 60 --attempts 4', 'description':'List 4 numpy versions of min 60 days age' } , 
        "l2":{'cmd':'python -m pyrano --l "numpy<2.4.0"', 'description':'List numpy versions older then 2.4.0 + including other default conditions from pyrano_cache/config.json' } , 
        "l3":{'cmd':'python -m pyrano --l "numpy>=2.3.5"', 'description':'List numpy versions >=2.3.5 + including other default conditions from pyrano_cache/config.json' } , 
        "l4":{'cmd':'python -m pyrano --l requests==2.32.3', 'description':'List requests==2.32.3 - will actually do initial analyzis for vulnerabilities' } , 
        
        "a1":{'cmd':'python -m pyrano --a numpy --minage 60 --attempts 4', 'description':'Analyze and if find good version create install file' } , 
        "a2":{'cmd':'python -m pyrano --a numpy==2.3.5', 'description':'Analyze and if find good version create install file' } , 
        "a3":{'cmd':'python -m pyrano --a "numpy>=2.3.5"', 'description':'Analyze and if find good version create install file' } , 
        "a4":{'cmd':'python -m pyrano --a boto3==1.42.4', 'description':'Analyze and if find good version create install file. If == is used will accept this version as exception even when vulnerabilities found.' } , 
        "a5":{'cmd':'python -m pyrano --a boto3==1.42.4  --accept urllib3==2.6.0', 'description':'Force accept exact version for boto3 and for urllib3 even if vulnerabilities found.' } , 
        
        "e1":{'cmd':'python -m pyrano --p env', 'description':'Audit current environment for packaged with vulnerabilities and fix versions. Will create a file to update 1 by 1.' } , 
        "s1":{'cmd':'python -m pyrano --show env-audit.json', 'description':'Nice display of json file.' } ,  
        "h1":{'cmd':'python -m pyrano --h env-audit.json', 'description':'Sha256 of file.' } , 
        "e2":{'cmd':'python -m pyrano --a env-audit.json', 'description':'Processing next/first package from env audit.' } , # condition e1 done 
        
        "r1":{'cmd':'python -m pyrano --p example-requirements.txt' , 'description':'Analyze requirements file. Result is json file to process. Note: test file if first created.' }, # condition: firs run python -m pyrano --createexample
        "r2":{'cmd':'python -m pyrano --a prepared-requirements-example-requirements.json' , 'description':'Analyze next requirement from json file from step r1' } 
        # "r3":'python -m pyrano --p example-requirements2.toml' , # condition: firs run python -m pyrano --createexample
        # "r4":'python -m pyrano --a prepared-requirements-example-requirements2.json'   
        
        } 
        
    _sys_exec_name=Path(sys.executable).stem+' '
        
    if opt and opt not in tt:
        print(f"\n No such option '{opt}' available")
        opt=''
        
    if not opt :
        print("\n Available test options (run 'pythom -m pyrano --test opt'):\n".replace('python ',_sys_exec_name))
        for k,v in tt.items():
            tmp_cmd=v['cmd'].replace('python ',_sys_exec_name)
            print(f" opt='{k}' will run cmd='{tmp_cmd}', description='{v['description']}'")
            
    else: # ELSE RUN EXAMPLE 
    
        if opt=='r1':
            if not _create_examples():
                return  # error creating example faild ... 
        elif opt=='e2': # ensure env audit exist    
            _p=Path('env-audit.json') 
            if not _p.exists() or not _p.is_file(): 
                print(f"\n\n no env-audit.json file ! - first run option e1: python -m pyrano --test e1".replace('python ',_sys_exec_name))
                return 
        elif opt=='r2': # ensure env audit exist    
            _p=Path('prepared-requirements-example-requirements.json') 
            if not _p.exists() or not _p.is_file(): 
                print(f"\n\n no {str(_p)} file ! - first run option r1: python -m pyrano --test r1".replace('python ',_sys_exec_name))
                return  
    
        _line='-'.join(['-' for _ in range(48)])
        print(f"\n\n {_line}")
        print(f"\n\tRUNNING TEST opt='{opt}', cmd='{tt[opt]['cmd']}'")
        print(f"\n\tDescription: {tt[opt].get('description')}")
        print(f"\n {_line}\n") 
        
        cmd=tt[opt]['cmd'].split()
        cmd[0]=sys.executable
        
        subprocess.run(cmd) 
            
            


    
def main(): 

    ap=args_proc()  
    
    if 'err' in ap: 
        oprint(ap['err'],'Error in argument parsing')     
    elif check_basics(ap):
    
        if 'quit' in ap:
            print('Action cancelled')    
        
        elif ap['action']=='test':    
            testing(ap['opt']) 
            
        elif ap['action']=='clear_logs':     
            clear_old_files(all_logs=True)          
        elif ap['action']=='clear_cache':      
            clear_old_files(pattern='p_wheels/*.whl', days_old=ap.get('clear_cache',-1))  
            oprint( clear_dir(ap['DEFAULT_CONFIG']["cache_dirs"]['pip_cache']), "Clear pip cache")        
        elif ap['action']=='hash_file' :    
            oprint(hash_file(ap['file_path']) ,'Hash file' ) 
            
        elif ap['action'] in ( 'list_versions', 'analyze', 'analyze+install',) :   
            init_package_exam(ap )   
        
        elif ap['action']=='install' :  
            pip_actual_install(ap['code'], ap['update']  )   
        
        elif ap and ap['action'] not in (  'createexample' , ):
            title=ap['action']
            del ap['action'], ap['DEFAULT_CONFIG']
            oprint(ap ,f"\n[green]{title.upper()}[/]" )

    # optional but better:
    _sys_exec_name=Path(sys.executable).stem+' '
    if is_packaging_missing:
        if ap.get('name') !=  'packaging' and ap.get('action')!='install':
            tmps='python -m pyrano --ai packaging --minage 30'.replace('python ',_sys_exec_name)
            print(f"\n ======= NEXT INSTALL packaging module - RUN '{tmps}' \n")    
    
    elif is_rich_missing and ap.get('name') !=  'rich' and ap.get('action')!='install':
        tmps='python -m pyrano --ai rich'.replace('python ',_sys_exec_name)
        print(f"\n ======= STRONGLY SUGGESTED TO GET VERIFY AND INSTALL rich module , RUN '{tmps}' ")    
        tmps='python -m pyrano --ai rich --minage 30'.replace('python ',_sys_exec_name)
        print(f" ======= to alter version age use --minage N, eg.: '{tmps}' ")   
 
 

if __name__ == "__main__":  

    main() 
    