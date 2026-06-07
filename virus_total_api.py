# get free key from virus total - allows to check wheels file sha256 independently 
# 

from .io_supl import *
from time import time  , sleep 



def get_vt_report(sha256_hash, _cfg ):
    
    vt_cache_file=f"{_cfg['main_dir']}/virus_total_cache/{sha256_hash}.json"
    
    ddf=read_file(vt_cache_file, dtype='txt', encoding="utf-8")
    if 'txt' in ddf:
        dd= json.loads(ddf['txt'])
        dd['NOTE']=f"Using Virus Total cache valid till {dd['valid_till']} "
        return dd

    _cfg['VIRUS_TOTAL_MAX_CHECKS_PER_RUN']-=1
    if _cfg['VIRUS_TOTAL_MAX_CHECKS_PER_RUN']<0:
        return {'err':f"VIRUS_TOTAL_MAX_CHECKS_PER_RUN={_cfg['VIRUS_TOTAL_MAX_CHECKS_PER_RUN']} reached - increase it for this package if too many dependencies (it may just take longer or break if internet connection or sth breaks).", 'retry':False}

    request_times=_cfg['request_times'] 
    clear_wait_lock(_cfg['VIRUS_TOTAL_LIMIT_PER_MINUTE'],request_times)   
    
    url = f"https://www.virustotal.com/api/v3/files/{sha256_hash}"
    headers = {
        "accept": "application/json",
        "x-apikey":  _cfg['VIRUS_TOTAL_API_KEY']
    } 
    
    request_times.append(time())
    write_txt_file(_cfg['request_times_path'], json.dumps(request_times[-_cfg['VIRUS_TOTAL_LIMIT_PER_MINUTE']:]),  overwrite =True)
    
    
    rdd=req_http('GET', url , headers=headers)
    
    if 'err' in rdd:  
        return rdd  
    
    data= rdd['json'] 
    data=data['data']['attributes']
    
    dt_1st_sub = datetime.fromtimestamp(data['first_submission_date'], tz=timezone.utc) 
    
    dt_last_ana = datetime.fromtimestamp(data['last_analysis_date'], tz=timezone.utc)  #.astimezone(timezone.utc)
    dtnow=datetime.now(timezone.utc)

    stats = data['last_analysis_stats']
    _checked=stats['malicious'] +stats['suspicious']+stats['undetected']
    
    crowdsourced_warnings=[] 
    crowdsourced_high=0
    if 'crowdsourced_ids_results' in data:
        for wi in  data['crowdsourced_ids_results']: 
            crowdsourced_warnings.append({'rule_id':wi['rule_id'], 'alert_severity':wi['alert_severity'], 'rule_msg':wi['rule_msg']})
            if wi['alert_severity']=='high':
                crowdsourced_high+=1
        stats['suspicious']=max(crowdsourced_high, stats['suspicious']) 
    # first_submission_days_ago
    summary={ 'malicious':stats['malicious'] 
            , 'suspicious':stats['suspicious']
            , 'checked':_checked
            , 'trust %': round(100*( _checked-(stats['suspicious']+stats['malicious'])  )/_checked,4)
            , 'crowdsourced_warnings': crowdsourced_warnings
            , 'size_mb': round(float(data['size']) /1048576,3)
            , 'times_submitted':data['times_submitted']
            # , 'first_submission_dt': dt_1st_sub 
            # , 'last_analysis_dt': dt_last_ana 
            , 'first_submission_date': dt_1st_sub.strftime("%Y-%m-%dT%H:%M:%Sz")
            , 'last_analysis_date': dt_last_ana.strftime("%Y-%m-%dT%H:%M:%Sz")
            , 'first_submission_days_ago': int( round( (dtnow-dt_1st_sub).total_seconds() / 86400 ,0) ) 
            , 'last_analysis_days_ago': int( round( (dtnow-dt_last_ana).total_seconds() / 86400 ,0) )
            , 'name':data['meaningful_name']
            , 'url':url
            } 
            
    if _cfg['VIRUS_TOTAL_CACHE_LIMIT_HOURS']>0:    
        dtn=datetime.now(timezone.utc)
        dtn+=timedelta(hours=_cfg['VIRUS_TOTAL_CACHE_LIMIT_HOURS']) #if _cfg['VIRUS_TOTAL_CACHE_LIMIT_HOURS']>0 else timedelta(hours=1) 
        summary["valid_till"] =dtn.strftime('%Y-%m-%d %H:%M:%Sz')     
        write_txt_file( vt_cache_file, json.dumps( summary, indent=2 ),  overwrite =True )
            
    return summary   
    
    
    

# 'VIRUS_TOTAL_MAX_CHECKS_PER_RUN':32
def clear_wait_lock(limit_n,request_times ):   
    if len(request_times)>=limit_n:
        td=  time() - request_times[-limit_n]
        st=int(62-td)
        if st>0:
            print(f"\n\tVirusTotal time lock 4/min limiter - sleep {st} s ")
            sleep(st) 