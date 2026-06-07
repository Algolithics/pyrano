=== WHAT IS IT
PYTHON Pre-install Gatekeeper based on Multi-Source Consensus
    PYPI info is verified against: 
    Google deps.dev , 
    Virus Total (check file hash + age ), 
    downloaded file hash 
FOR ALL DEPENDENCIES ! 
Tested on Windows and Linux / Python 3


=== GOAL
Verify all dependencies to provide easy check and supply chain attack protection


=== INIT REQUIREMENTS
PYTHON INSTALLED (may be without pip!)
SOURCE OF THIS PACKAGE
Virus Total api key (free opt available with 4 requests / minut limit)


=== HOW IT WORKS
All actions are step wise:
1. analyze -> create install file if no major blocks
2. apply install file 
The  result of analyzis is an install file summary - only if any version passed all checks and conditions 
By default min age days is set to 181 - change while running using opt --minage eg.: --minage 30  
analyzis is run with some minimum version age 
to prevent accidental installs the install code (install file name last token) must be provided with opt eg.: --i eea3f2 
Files from analyzis are generated in pyrano_cache directory

There are basically always 2 steps: analyzis --a and installation --i 
They can be joined together --ai but will work only if the analyzis didn't fail (package found for conditions)


=== INITIALIZATION:
Create fresh env eg.:
    python -m venv venv0 --without-pip
Copy/unpack main pyrano folder inside the env site-packages
Get free api key from Virus Total 
... now assuming above using pyrano:
Verify and install pip: 
    python -m pyrano --getpip --minage 30 
Verify and install packaging: 
    python -m pyrano --ai  packaging  --minage 30  
Optional but strongly recommended verify and install RICH module / much better cli visibility:
    python -m pyrano --ai  rich  --minage 30  


=== BASIC USAGE  
List numpy version (for default min age) 
    python -m pyrano --l numpy   
List numpy version >=30 days   
    python -m pyrano --l numpy --minage 30
Analyze numpy version>=30 days 
    python -m pyrano --a numpy --minage 30
Install numpy using code = last install file token after -eg. for file install_summary-numpy==2_4_0rc1-6bf431.txt
    python -m pyrano --i 6bf431


=== ADVANCED - COVERING EXCEPTIONS like false positives, requires user decision
Example dropping on dependency - option to add exception , can also be --accept name1==version1,name2==version2,or-even-file-hash-sha256
    python -m pyrano --a boto3==1.42.4
    python -m pyrano --a boto3==1.42.4  --accept urllib3==2.6.0

Environement scan + easy updates 
    create scan result 
        python -m pyrano --p env 
    process scan result (take first one package)
        python -m pyrano --a env-audit.json
    install package 
        python -m pyrano --i install-code from above / if any 
    analyze selected package:
        python -m pyrano --a env-audit.json:selected-package
This works by analyzing and installing 1 package at a time.
        

Analyze requirements files txt/toml 
    create examples: 
        python -m pyrano --createexample
    first step processing init files:
        python -m pyrano --p example-requirements.txt
    analyze (get first)
        python -m pyrano --a prepared-requirements-example-requirements.json
    install:    
        python -m pyrano --i code-from-above 
This works by analyzing and installing 1 package at a time.


Additional actions: 
Load and diplay json txt file (more visible using rich module then simple txt view): 
    python -m pyrano --show file-path.txt
Sha256 for file: 
    python -m pyrano --h file-path.txt

Additional options:
--update 
    if package exists installing it requires
--attempts - handy overwrite the default file 8 eg. --attempts 2
--clear_logs - delete generated files 
--clear_cache , eg.: --clear_cache 2 - delete wheels files older then 2 days and clear pip cache folder

