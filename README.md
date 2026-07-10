
=== WHAT IS PYRANO
Pyrano is PIP security guard - allows you to verify package safety before installation.
This includes all package dependencies!
User have full control and can review safety checks before installation.

Examples (more below):
    "python -m pyrano --l numpy --minage 60" will list numpy versions >=60 days
    "python -m pyrano --a numpy --minage 60" will analyze numpy versions >=60 days (starting 1st one) and create install file if no objections
    ... if no vulnerabilities/malware/too low age and hash match downloaded file - installation file will be created eg. install_summary-numpy==2_4_0rc1-6bf431.txt 
    "python -m pyrano --i 6bf431" will install the package and dependencies specified in the file name ending with the code ^^^


=== HOW IT WORKS
PIP dry run resolves dependencies, then main package and dependencies are scanned by:
- Google osv.dev, checking vulnerabilities details
- Virus Total (ensuring whl file hash + scan against malware) - this also confirm hash match pypi - for aged files this basically proves no file tampering
- downloaded file hash is checked against declared one
- user defines minimum age requirement - due to growing supply chain attacks pyrano also allows to set minimum preferred package age in days
- user has full control, can review analyzis and decide on installation 


=== REQUIREMENTS
- Python 3 installed, best 3.11, 3.8+ should also work (may be without pip!)
- Virus Total api key (free opt available with 4 requests / minut limit)
- PIP is initially optional - pyrano allows to also scan and install pip! 
- Packaging is initially optional - pyrano allows to scan and install packaging module 
- Rich is optional but strongly recommended for visibility/nice view inside cli


=== WORKFLOW DETAILS
All actions are stepwise:
1. arg --a : analyze package version and create install file if no major blocks
The  result of analyzis is an install file summary - only if any version passed all safe checks and conditions 
By default min age days is set to 181 - change while running using opt --minage eg.: --minage 30  
2. review installation file / details for analyzed package version
3. decide if to installation the version: --i file-code
To prevent accidental install the code (install file name last token) must be provided with opt eg.: --i eea3f2 
Files from analyzis are generated in pyrano_cache directory

The 2 steps --a and --i can be joined:   --ai 
This will work only if the analyzis didn't fail (package found for safe conditions) and user will have to confirm to install.


=== HOW TO START ( on linux use python3)
- Create fresh env eg.: python -m venv venv0 --without-pip
- Activate the new env 
- Copy/unpack main pyrano folder inside the env site-packages to get site-packages/pyrano
- Get free api key from Virus Total  
- Verify and install pip (lower package age may be better for pip - here using 30 days):  python -m pyrano --getpip --minage 30 
- Verify and install packaging  (lower package age may be better for pip - here using 30 days):  python -m pyrano --ai  packaging  --minage 30  
- Recommended verify and install RICH module: python -m pyrano --ai  rich  --minage 30  


=== BASIC USAGE EXAMPLES
- List numpy versions :  python -m pyrano --l numpy   
This will apply default min age value = 181, and default --attempts  = 8  , both can be overwritten by args --minage, --attempts
- List numpy version >=60 days : python -m pyrano --l numpy --minage 60 --attempts 4
- Analyze numpy version>=60 days: python -m pyrano --a numpy --minage 60
- Analyze boto3 selected version (if version is provided age verification is not applied) : python -m pyrano --a boto3==1.42.4
- Install numpy using code = last install file token after "-" before "." dot, eg. for file install_summary-numpy==2_4_0rc1-6bf431.txt : python -m pyrano --i 6bf431


=== COVERING EXCEPTIONS like false positives, requires user decision
If analyzis is breaking on dependency - option to add exception , can also be used.
There are 2 ways, by specifying versions of dependencies or just hash of the whl file: --accept name1==version1,name2==version2,or-even-file-hash-sha256
Example breaking analyzis:    python -m pyrano --a boto3==1.42.4
Example adding dependency exception:    python -m pyrano --a boto3==1.42.4  --accept urllib3==2.6.0


=== ENVIRONMENT AUDIT
- create scan result: python -m pyrano --p env 
- process scan result (take first one package): python -m pyrano --a env-audit.json
- if above succeeded install package : python -m pyrano --i install-code from above / if any applicable
- analyze user selected package from the env audit: python -m pyrano --a env-audit.json:selected-package
This works by analyzing and installing 1 package (with it's dependencies) at a time from the env audit .
        

=== ANALYZE REQUIREMENTS FROM FILES txt/toml
- create examples:  python -m pyrano --createexample
- first step processing init files: python -m pyrano --p example-requirements.txt
- analyze (get first package from list): python -m pyrano --a prepared-requirements-example-requirements.json
- install:   python -m pyrano --i code-from-above 
This works by analyzing and installing 1 package (with it's dependencies) at a time from the env audit .


=== Additional actions
- Load and diplay json txt file (more visible using rich module then simple txt view):  python -m pyrano --show file-path.txt
- Calcualte Sha256 for file:  python -m pyrano --h file-path.txt


=== Additional options:
'--update' : if package already exists installing it requires adding this flag
'--attempts' - handy overwrite the default file 8 eg. --attempts 12
'--clear_logs' - delete generated files 
'--clear_cache' , eg.: --clear_cache 2 - delete wheels files older then 2 days and clear pip cache folder


=== NOTE on optimization / limitations
- due to Virus Total free limit 4 checks per minute the --attempts argument limit the time spent on dependecies analyzis 
- if the package has no dependencies it will try all attempts on the main package 
- if the package has dependencies - only the first version will be taken and the attempts will be used for dependencies 
If that will fail for any reason (malware or some other issues) it's best to try direct version analyzis  like --a numpy==2.1.0 or change the --minage value 