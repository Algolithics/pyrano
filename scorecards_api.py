# Fetch OpenSSF Scorecard (Reputation) via their public API.
# Scorecard tracks by repo (GitHub), PyPI metadata usually links to it.
# This is a simplified check against their public dataset.
    
from .io_supl import * 
        
def securityscorecards_api_get_package_score(package_name, pypi_info_project_urls, MARK_SCORECARD_SCORE_BELOW ): 
    
    if not pypi_info_project_urls :
        return {'WARNING':f"Could not get score for {package_name} because pypi_info_project_urls is None", 'package_score':-3}  
    
    package_name=safe_url_args(package_name) 
    
    github_link = next((v for k, v in pypi_info_project_urls.items() if 'github.com' in v.lower()), None)
    if not github_link:
        return {'WARNING':f"No GitHub link found on PyPI for {package_name}", 'package_score':0}
    
    match = re.search(r"github\.com/([^/]+)/([^/]+)", github_link)
    if not match:
        return  {'WARNING':f"Could not parse GitHub URL for {package_name} in github_link: {github_link}", 'package_score':0}  
    org, repo = match.groups()
    repo = repo.split('/')[0]
    
    url = f"https://api.securityscorecards.dev/projects/github.com/{org}/{repo}"
    
    _psa=f'packange_score_above_{MARK_SCORECARD_SCORE_BELOW}'
    ana={_psa: False,  'score_url':url}
    try: 
        
        rdd=req_http('GET', url  )
        
        if 'err' in rdd: 
            ana['package_score']=-1
            ana['WARNING']=f"Could not get package {package_name} score,  {rdd['err']}"
        else: 
            ana['package_score']= rdd['json'].get('score', None) 
            ana[_psa]=float(ana['package_score']) > MARK_SCORECARD_SCORE_BELOW  
            
            
    except Exception:
        ana['package_score']=-2
        ana['WARNING']=f"Error: could not get package {package_name} score, error: {format_exc() }"
        
    return ana

