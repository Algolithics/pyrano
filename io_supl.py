# io_helpers  

import argparse
import json 
import hashlib 
import urllib.parse 
import urllib.request 
from urllib.error import URLError, HTTPError

import re  
from datetime import datetime, timezone, timedelta
from traceback import format_exc   
from pathlib import Path
from time import sleep, time as ttime
import sys
import os
import shutil
import platform        

from importlib import resources
import zipfile
import tarfile

 
###############################################################################
#
# PACKAGING REPLACEMENT - less depepdencies 
# excerpt from packaging 
#
        
# copy from packaging - said to be faster then re !  # return re.sub(r"[-_.]+", "-", target_name_in).lower() 
def canonicalize_name(name):
    value = name.lower().replace("_", "-").replace(".", "-") 
    while "--" in value:
        value = value.replace("--", "-")
    return value 
    
# default replacement for more advanced packaginf version!    
def parse_version(xstr): 
    tmp=[0,0,0]
    for ii, el in enumerate(xstr.split('.',2)):
        try:
            tmp[ii]=int(el)
        except Exception:
            break 
            
    return tuple(tmp)
    
def parse_wheel_filename(filename):
    if not filename.endswith(".whl"):
        return {'err': f"[parse_wheel_filename]: wrong file name, no '.whl': {filename} " }
    try:
        parts = filename.split("-" ) 
        name = canonicalize_name(parts[0] ) 
        version = parts[1] #Version(parts[1])
        return {'name':name, 'version':version }
    except Exception : 
        return {'err': f"[parse_wheel_filename]: {filename} ->\n {format_exc()}" }

# default replacement for more advanced packaginf version!  
def Version(xstr):  
    return (0,0,0)
    
# packaging replacement done 
###################################



is_packaging_missing=True 
try:
    from packaging.version import Version  # used in exam
    from packaging.version import parse as parse_version # used in google api   
    from packaging.requirements import Requirement  # pypi  
    is_packaging_missing=False 

except Exception: 
        
    def Requirement(x):
        return {'err': f"Action not allowed for safe deep dependency scanning!\n{packaging_missing_msg}" }
        
    




rprint=None
is_rich_missing=True 
try: 
    from rich import print  as rprint
    from rich.json import JSON
    from rich.console import Console
    from rich.tree import Tree 
    is_rich_missing=False 
except Exception:
    rprint=print





def load_config():
    
    main_dirs=[ "./pyrano_cache",    "./pyrano_cache/p_cache", "./pyrano_cache/p_wheels", "./pyrano_cache/virus_total_cache" ]
    assert_dir_exist(main_dirs)  
    
    cfg={
        'MIN_AGE_DAYS':91   
        , 'MAX_ATTEMPTS': 8 # for dependencies, should be enough, in case many small updates increase
        , 'VIRUS_TOTAL_API_KEY_FILE':'./pyrano_cache/virustotal-api-key.txt'
        , 'VIRUS_TOTAL_LIMIT_PER_MINUTE':4  
        , 'VIRUS_TOTAL_CACHE_LIMIT_HOURS':4  # set 0 for no cache
        , 'VIRUS_TOTAL_MAX_CHECKS_PER_RUN':32 # if 4 re/min gives max 8 min session, just to have a safe limit  
        , 'MARK_SCORECARD_SCORE_BELOW':6   
        } 
        
    _config_file=    './pyrano_cache/config.json'
    rf=read_file(_config_file, dtype='txt', encoding="utf-8")    
    if 'err' in rf: 
        wf=write_txt_file(_config_file, json.dumps(cfg, indent=2) ) 
        oprint(wf,'[green] Created config file[/]') 
    else:
        cfgtmp=json.loads(rf['txt']) 
        for k in cfg: # overwrite 
            if k in cfgtmp: 
                cfg[k]=cfgtmp[k] 
                        
        
    cfg["cache_dirs"]={'pip_cache':"./pyrano_cache/p_cache", 'pip_wheels':"./pyrano_cache/p_wheels"}
    
    cfg['request_times_path']='./pyrano_cache/virus_total_cache/request_times_virus_total_lock.txt' # will write to apply in next sessions 
    cfg['request_times']=[] 
    dd=read_file(cfg['request_times_path'] )  
    if 'txt' in dd:
        cfg['request_times']=json.loads(dd['txt'])   
    
    dd=read_file(cfg['VIRUS_TOTAL_API_KEY_FILE'], dtype='txt', encoding="utf-8")
    _default_key='REPLACE_THIS_WITH_API_KEY'
    _please_replace=f"\n\n ---> Please insert api key in {cfg['VIRUS_TOTAL_API_KEY_FILE']} (replace the default string!)\n\n"
    if 'txt' not in dd: 
        print(f"[!!!] Api key file missing {cfg['VIRUS_TOTAL_API_KEY_FILE']} - cannot verify hash and check vulnerabilities. You can get free api key from Virus Total with 4 requests per minute limit - good enough. "  )
        
        create_api_key_file=write_txt_file(cfg['VIRUS_TOTAL_API_KEY_FILE'], _default_key,  overwrite =False)    
        if 'err' in create_api_key_file:
            cfg= create_api_key_file 
        else:
            oprint(create_api_key_file, _please_replace) 
            cfg= {'err': _please_replace }
    else:     
        cfg['VIRUS_TOTAL_API_KEY']=dd['txt'].strip()  
        if cfg['VIRUS_TOTAL_API_KEY']==_default_key:
            cfg= {'err': _please_replace }
        else:
            cfg['main_dir']=    main_dirs[0]  
    
    return cfg 
    


def safe_url_args(argstr): 
    return urllib.parse.quote(argstr)



def urllib_request(method, url, headers=None, params=None, data=None,  _json=None, body = None, timeout=5):

    if params:
        url = url + '?' + urllib.parse.urlencode(params)
        
    method=method.upper() 
    
    if _json :
        body = json.dumps(_json).encode()
        if headers is None:
            headers = {}
        headers['Content-Type'] = 'application/json'
        data=_json 
        
    if data:
        body = json.dumps(data).encode() 
    
    req = urllib.request.Request(url, data=body, method=method)
    
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)

    actual_timeout = max(timeout) if isinstance(timeout, tuple) else timeout # in case tuple passed 
    try:
        with urllib.request.urlopen(req, timeout=actual_timeout) as r: # return json.loads(r.read().decode())
            link_header = r.headers.get('Link', '') 
            next_url = None
            if link_header:
                match = re.search(r'<([^>]+)>;\s*rel="next"', link_header)
                next_url = match.group(1) if match else None
        
            return {'result': r.read().decode(), 'next_url':next_url  }
            
    except HTTPError as e: 
        status_code=e.code
        msg= e.read().decode()
        if status_code==429 :
            msg+="\nRate limit exceeded?\n"  
        return {'err': msg, 'status_code':status_code }
    except Exception:
        return {'err': format_exc(), 'status_code':None }
        



 
def req_http(method, url, **kwargs): 
    kwargs.setdefault('timeout', 10)
    kwargs.setdefault('retry_times', 0)
    kwargs.setdefault('retry_wait', 60)
    try:
        kw2={k:v for k,v in kwargs.items() if k not in ('retry_times','retry_wait','json')}
        if 'json' in kwargs:
            kw2['_json']=kwargs['json'] # keep clean not overwrite json module 
        
        x=urllib_request( method, url, **kw2 )
        
        if 'err' in x:
        
            if x['status_code']==429:
                rt=int( kwargs.get('retry_times', 0)    )
                if rt>0: 
                    kwargs['retry_times']= rt-1            
                    rw= kwargs.get('retry_wait', 0)  
                    if rw>0: 
                        sleep(rw)
                    print(f"\n{url} request attempt failed, code: {x['status_code']}, msg: { x['err'] }, trying again...")
                    return req_http(method, url,  **kwargs)
            else:
                return x # {'err': msg, 'status_code':status_code }
            
        return {'json': json.loads(x['result']), 'next': x['next_url'] }   
        
    except Exception:
        print(format_exc())
        xs=str(x)
        if len(x)>2024:
            xs=f"\n{xs[:1024]} ... \n{xs[-1024:]}"
        return {'err': f"[req_http] Request wrapper exception / processing error?\n {format_exc()}\n {xs}"  }
        


def download(url, file_path, sha256=None, _timeout=60):  
    try: 
     
        if Path(file_path).exists() and sha256:
            dd_hash=verify_local_sha256(file_path,sha256 ) #{"hash":, 'confirmed':False, err }
            if dd_hash['confirmed']: 
                return {'file_path': file_path , 'dd_hash': dd_hash  }  

        req = urllib.request.Request(url)
        with urllib.request.urlopen(req, timeout=_timeout) as response:
            if response.status != 200:
                raise HTTPError(url, response.status, 'Download failed', {}, None)
            
            with open(file_path, 'wb') as file:
                chunk_size = 4 * 1024 * 1024
                while True:
                    chunk = response.read(chunk_size)
                    if not chunk:
                        break
                    file.write(chunk)

        return {'file_path': file_path} #, 'version': _pref}
    except Exception:
        return {'err': f"Failed to download {url} to {file_path}, reason:\n{format_exc()}"}


    
def key_extend_count(k,v):
    if type(v) in (list,tuple) and type(k)==str:
        _l=len(v)
        return f"{k} ({_l})", _l
    return k, None
    


def _overwr(init_mark,val):
    recognize_colors={ 'red':( False, None ,'BAD ', 'Failed','WARNING','No package','MUCH LATER','MALWARE MARKED','SUPPLY_CHAIN_PROBLEM' 
                            ,'No Virus Total data','Bad or unknown vulnerabilities'  ,"HIGH VULNERABILITY","UNKNOWN LEVEL VULNERABILITY", 'rejected', 'ACCEPTED BAD/UNKNOWN', 'DANGER', '[!!] V')
                    , 'green':( True ,'confirmed','Check other versions for', 'already') 
                    # , 'bright_blue':['NOTE', 'total_size_mb', 'size_mb']
                    , 'bright_magenta':('days age not in','low_score','EXCEPTION','first submitted later','Vulnerabilities','AGE MISMATCH','Selected max available age for subpackage' ,'age_days')  }
    for k in ('red','green','bright_magenta'): #, 'bright_blue'):
        v=recognize_colors[k]
        if val in v :
            return k 
        elif sum([1 for vi in v if str(vi) in str(val)]): # part string match  
            return k 
    return init_mark 
    
    
    
def limit_str_chars(xstr,_limit=2048):
    if type(xstr)==str and len(xstr)>_limit:
        l2=_limit//2
        return f"{xstr[:l2]} ... (LIMITED LONG STRING) ... {xstr[-l2:]}"
    return xstr
        
    

def dict_to_tree(data, tree):  

    if isinstance(data, dict):
        for key, value in data.items(): 
            key, _l=key_extend_count(key,value) 
            _mark = _overwr('cyan',key) if _l else 'cyan'
            branch = tree.add(f"[{_mark}]{key}[/{_mark}]") 
            
            dict_to_tree(value, branch)
    elif isinstance(data, list) or isinstance(data, tuple):
        
    
        _mark='yellow'
        for index, item in enumerate(data): 
            if type(item) in (list,tuple,dict):
                branch = tree.add(f"[{_mark}]# {index}[/{_mark}]")
                dict_to_tree(item, branch) 
            else:
                _mark = _overwr('grey66',item)
                _item=limit_str_chars(item)
                tree.add(f"[{_mark}]# {index}: {_item}[/{_mark}]")
    else:
        _mark = _overwr('white',data)   
        _data=limit_str_chars(data)
        tree.add(f"[{_mark}]{_data}[/{_mark}]")
        
        
        

def oprint(obj, title=None, root_color='bold yellow', verbose=True, _sort_keys=True): 
    if not verbose:
        return json.dumps(obj,indent=4,  sort_keys=_sort_keys) #pformat(obj, indent=1, width=128)
    
    if  rprint in (print, None): 
        tmp=json.dumps(obj,indent=4,  sort_keys=True)
        if title:
            print(f"\n\n === {title.upper()} === ")
            tmp='\n\t'+tmp.replace('\n','\n\t').replace('\\n','')
        print(tmp)
    else:    
        title=title or ''
        _l=0
        if '[/' not in title and '/]' not in title :
            title, _l=key_extend_count(title,obj)
            _mark = _overwr(root_color,title)  if _l else root_color
            title=f"\n [{_mark}]{title.upper()}[/]"
        tr  = Tree(title)
        dict_to_tree(obj, tr ) 
        if 'WARNING' in title and not _l: 
            tr.add(f"[green]Zero warnings![/]") 
        
        rprint( tr ) 
        print('\n')



    


def hash_str(s):
    sha256_hash = hashlib.sha256()  
    sha256_hash.update(s.encode())
    return sha256_hash.hexdigest()
    
    
    
def hash_file(filep):    
    sha256_hash = hashlib.sha256() 
    dd=read_file(filep, dtype='bytes' )
    if 'bytes' not in dd:
        return  {'err': f"No such file? {dd}", 'file':str(filep) }
        
    sha256_hash.update(dd['bytes'])
    return {'SHA256': sha256_hash.hexdigest(), 'file':str(filep)    }



def verify_local_sha256( filep, expected_sha256):   
    h=hash_file(filep)  
    if 'SHA256' in h:
        if h['SHA256']==expected_sha256:
            return  {"hash":f"Correct file {filep} sha256:\n{h['SHA256']}\n vs declared sha256:\n{expected_sha256}", 'confirmed':True } 
        else:
            return  {"hash":f"WRONG! file {filep} sha256:\n{h['SHA256']}\n vs declared sha256:\n{expected_sha256}", 'confirmed':False }  
    
    return  {"err":f'??? {h}', 'confirmed':False }      



def assert_dir_exist(dir_str_list):
    dirs={}
    for di in dir_str_list:
        dirs[di]=Path(di)
        dirs[di].mkdir(parents=True, exist_ok=True)
    return dirs  
    
    

def clear_dir(dir_str):
    dirp=dir_str if type(dir_str)!=str else Path(dir_str) 
    deleted=[]
    try:
        for f in dirp.iterdir():
            if f.is_dir():
                shutil.rmtree(f)
            else:
                f.unlink()    
            deleted.append(f)
        return {'deleted':deleted}
    except Exception:
        return {'err':format_exc()}



# dtype txt or bytes, encoding default or none 
def read_file(path, dtype='txt', encoding="utf-8"):#{'txt': 'err'
    file_path = Path(path)

    if file_path.exists() and file_path.is_file(): 
        if dtype=='txt':
            return {'txt': file_path.read_text(encoding=encoding) , 'encoding':encoding}
        else:
            return {'bytes': file_path.read_bytes() }
            
    else: 
        return {'err': f"No such file? {file_path}"  }
        



def read_json_file(fp,_print=False):
    dd=read_file(fp, dtype='txt', encoding="utf-8")
    if 'err' in dd:
        return dd
    if _print:
        oprint(json.loads(dd['txt']),f"File {fp} content")
    return {'content':json.loads(dd['txt'])   }
    



def write_txt_file(file_path:str, strx:str, mode:str='w',_enc:str="utf8",overwrite:bool=False)->dict:    
    try:
        file_path=str(file_path)
        _path = Path(file_path)
        _exists=_path.exists()
        
        if mode =='a':
            overwrite=True
        if _exists and not overwrite:
            return {'err':f"File {file_path} already exists!", 'file_already_exists':_exists, 'err_file_path':file_path}     #, to overwrite pass argument overwrite=True  
        if 'b' in mode: 
            with open(file_path, mode ) as f:
                f.write(strx)
        else:  
            with open(file_path, mode, encoding=_enc, newline='') as f:
                f.write(strx)
        return {'result':f"{'Overwritten' if _exists else 'Created'} file: {file_path}", 'file_path':file_path} 
    except Exception:
        return {'err': f"Writing file {file_path} failed: {format_exc()}" } 

        
        
# Source for top 5,000 most downloaded PyPI packages
def get_top_packages_list( ): 
    try:
        with resources.files("pyrano.data").joinpath("top_pypi_cache.json"  ).open("r") as f:
            data = f.read() 
            return json.loads(re.sub(r"[-_.]+", "-", data).lower()    ) # faster single sub single json loads 
    except Exception:
        return {'err':format_exc()}



    
    

def load_install_code(_code):
    dtn =datetime.now(timezone.utc)
    dtns=dtn.strftime('%Y-%m-%d %H:%M:%Sz') 
    fp=f'install_summary-*{_code}.txt'
    
    path = Path("./pyrano_cache") 
    for file in path.glob(fp): 
        if file.exists() and file.is_file(): 
            print(f"Loading install file {file} from code {_code}")
            fc=file.read_text(encoding='utf-8')  
            j=json.loads(fc) 
            if "valid_till" in j and j["valid_till"]<dtns: # delete
                vt=datetime.strptime(j["valid_till"],'%Y-%m-%d %H:%M:%Sz').replace(tzinfo=timezone.utc) 
                return {'err':f" {file} - expired {dtn-vt} ago, {j['valid_till']} < {dtns}\n Make fresh analyzis."}
            j['install_file']=str(file)
            return j 
    return {'err':f" No such file {fp}" }



# virus_total_cache
# clearing files:   'rejected-*.txt', 'dependency_summary-*.txt', 'env-audit.json', 'install_summary-*.txt','virus_total_cache/*'
def clear_old_files(pattern=None, all_logs=False, days_old=6666): #'rejected-*.txt'
    del_cc=0
    path = Path("./pyrano_cache") 
    
    if pattern :  
        nowtt = ttime()
        for file in path.glob(pattern):
            file_age_days = int ( (nowtt - file.stat().st_mtime) / 86400 )
            if days_old!=6666 and file_age_days <= days_old:
                continue
            file.unlink()
            if days_old!=6666:
                print(f"\tdeleted {file} age days {file_age_days} > {days_old}  ")
            else:
                print(f"\tdeleted {file} ")
                
            del_cc+=1
        return 
        
    print(f"\nClearing old files ...")
        
    if all_logs: # env audit and parsed dependencies - leavign in main dir - exception  
        print(['env-audit.json', 'prepared-requirements*' ])
        path2 = Path(".") 
        for sp in ['env-audit.json', 'prepared-requirements*' ]:
            for file in path2.glob(sp):
                if file.exists() and file.is_file(): 
                    file.unlink()
                    print(f"\tdeleted {file}  ") 
                    del_cc+=1
        
        
    _todel=['rejected-*.txt', 'dependency_summary-*.txt']
    print( _todel )
    # all file prev session excep the install as long as it's valid 
    for sp in _todel:
        for file in path.glob(sp):
            if file.exists() and file.is_file(): 
                file.unlink()
                print(f"\tdeleted {file}  ") 
                del_cc+=1
            
    # special case virus total + install - got valid dates !
    dtn =datetime.now(timezone.utc)
    dtns=dtn.strftime('%Y-%m-%d %H:%M:%Sz') 
    for pat in ('install_summary-*.txt', 'virus_total_cache/*'):
        for file in path.glob(pat): 
            if file.exists() and file.is_file(): 
                if all_logs:
                    print(f"\tdeleted {file} ")
                    file.unlink()
                    del_cc+=1
                    continue 
                 
                fc=file.read_text(encoding='utf-8')  
                j=json.loads(fc)   
                if "valid_till" not in j:
                    print(f"\tdeleted {file} - no valid till condition")
                    file.unlink()
                    del_cc+=1
                elif "valid_till" in j and j["valid_till"]<dtns: # delete
                    vt=datetime.strptime(j["valid_till"],'%Y-%m-%d %H:%M:%Sz').replace(tzinfo=timezone.utc)
                    print(f"\tdeleted {file} - expired {dtn-vt} ago, {j['valid_till']} < {dtns}")
                    file.unlink() 
                    del_cc+=1
                    
    print(f"Deleted {del_cc} file(s).\n")

 