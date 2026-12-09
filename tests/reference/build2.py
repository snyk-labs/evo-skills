import json,collections
root='/Users/sbroadaway/git/juice-shop/'
R1=json.load(open(root+'rift-output.json'))['findings']
B=json.load(open(root+'rift-output-2nd-run.json'))['findings']
S=json.load(open(root+'snyk-code-output.json'))['runs'][0]
rules={r['id']:r['shortDescription']['text'] for r in S['tool']['driver']['rules']}
prod=[x for x in S['results'] if not x['ruleId'].endswith('/test')]
def loc(x):
    l=x['locations'][0]['physicalLocation']; return l['artifactLocation']['uri'], l['region']['startLine']
dups={50:6,51:10,8:10,41:23,45:25,35:27,52:14,53:31,46:16}
r1map={0:24,1:17,2:19,3:20,5:28,6:14,7:0,9:29,10:25,11:23,12:31,13:37,14:8,15:28,16:4,17:32,18:26,19:16,20:3,21:30,24:38,25:22,27:13,29:6,30:5,31:10,33:18,34:14,36:9,38:2,39:34,40:40,42:12,48:36,56:36,58:35}
extra_r1={11:[33]}  # run2 #11 also covers r1 address IDOR
cls={0:'Injection & input handling',1:'Injection & input handling',2:'Business logic',3:'Injection & input handling',4:'Authentication',5:'Broken access control',6:'Broken access control',7:'Code execution',9:'Data exposure',10:'Crypto & secrets',11:'Broken access control',12:'Authentication',13:'Injection & input handling',14:'Injection & input handling',15:'Broken access control',16:'Broken access control',17:'Injection & input handling',18:'Business logic',19:'Injection & input handling',20:'Business logic',21:'Broken access control',22:'Cloud & container config',23:'Authentication',24:'Authentication',25:'Authentication',26:'Injection & input handling',27:'Data exposure',28:'Authentication',29:'Code execution',30:'Broken access control',31:'Injection & input handling',32:'Cloud & container config',33:'Authentication',34:'Broken access control',36:'Authentication',37:'Cloud & container config',38:'Data exposure',39:'Data exposure',40:'Crypto & secrets',42:'Code execution',43:'Injection & input handling',44:'Data exposure',47:'Injection & input handling',48:'Authentication',49:'Data exposure',54:'Cloud & container config',55:'Authentication',56:'Authentication',57:'Cloud & container config',58:'Injection & input handling'}
snyk={3:['routes/login.js:29'],6:['routes/keyServer.js:13','routes/logfileServer.js:13','routes/quarantineServer.js:13'],34:['routes/fileServer.js:30'],10:['lib/insecurity.js:21','lib/insecurity.js:22'],12:['server.js:72'],13:['routes/search.js:14','routes/search.js:13'],14:['routes/redirect.js:16'],17:['routes/fileUpload.js:49','routes/fileUpload.js:37','routes/fileUpload.js:42'],26:['frontend/src/app/search-result/search-result.component.ts:144'],31:['routes/updateProductReviews.js:14'],43:['frontend/src/app/last-login-ip/last-login-ip.component.ts:36'],47:['frontend/src/app/administration/administration.component.ts:52','frontend/src/app/administration/administration.component.ts:68'],58:['routes/profileImageUrlUpload.js:19','routes/profileImageUrlUpload.js:28','routes/profileImageUrlUpload.js:16','routes/profileImageUrlUpload.js:27'],
 18:['routes/likeProductReviews.js:15','routes/likeProductReviews.js:25','routes/likeProductReviews.js:18','routes/likeProductReviews.js:35'],29:['routes/userProfile.js:54','routes/userProfile.js:16']}
deeper={18:'Same code: Snyk Code reports NoSQL injection; Rift reports the race condition',29:'Snyk Code saw XSS and a missing rate limit; Rift found eval() of the username, which is remote code execution'}
notes={6:'Snyk Code flagged path traversal in the file handlers; Rift reports the real issue, unauthenticated access',43:'Snyk Code flagged the frontend sink; Rift traced it to the unsanitized True-Client-IP header on the server',
 26:'Same sink',47:'Same sinks',0:'NoSQL $where injection missed by Snyk Code',1:'XXE missed by Snyk Code',19:'NoSQL $where injection missed by Snyk Code',23:'Token forgery: no tainted sink for SAST to match'}
sevr={'critical':0,'high':1,'medium':2,'low':3}
out=[]
for i,f in enumerate(B):
    if i in dups: continue
    group=[i]+[k for k,v in dups.items() if v==i]
    sev=min((B[j]['severity'] for j in group),key=lambda s:sevr[s])
    c=cls[i]
    if c=='Cloud & container config': cat='iac'
    elif i in deeper: cat='deeper'
    elif i in snyk: cat='overlap'
    else: cat='rift'
    new = i not in r1map and i not in extra_r1
    r1=[r1map[i]] if i in r1map else []
    r1+=extra_r1.get(i,[])
    out.append({'i':i,'title':f['title'],'sev':sev,'cat':cat,'cls':c,'new':new,'r1':[R1[k]['title'] for k in r1],'r1sev':[R1[k]['severity'] for k in r1],
      'files':sorted({l['file_path'] for j in group for l in B[j]['locations']}),'snyk':snyk.get(i,[]),'note':deeper.get(i,notes.get(i,'')),
      'dupcount':len(group)-1,'desc':f['description'],'fix':f['fix_plan']})
assert len(cls)==50 and len(out)==50
covered=set(r1map.values())|{33}
missing=[k for k in range(len(R1)) if k not in covered and k not in (21,39)]
used={k for o in out for k in o['snyk']}
sonly=[]; matched=0
for x in prod:
    f,l=loc(x)
    if f'{f}:{l}' in used: matched+=1
    else: sonly.append({'rule':rules[x['ruleId']],'file':f,'line':l})
D={'rift':out,'missing':[{'title':R1[k]['title'],'sev':R1[k]['severity']} for k in missing],'snyk_prod':len(prod),'snyk_matched':matched,'snyk_only':sonly,'raw':len(B),'dups':len(dups)}
json.dump(D,open('data2.json','w'),indent=1)
C=collections.Counter
print('cat',C(o['cat'] for o in out)); print('new',sum(o['new'] for o in out), C((o['cat']) for o in out if o['new']))
print('sev all',C(o['sev'] for o in out)); print('sev no-snyk', C(o['sev'] for o in out if o['cat'] in('rift','iac')))
print('cls',sorted(C((o['cls'],o['cat']) for o in out).items()))
print('missing',D['missing'])
print('snyk matched',matched,'only',len(sonly)); print(C(s['rule'] for s in sonly))
print('overlap+deeper findings', sum(o['cat'] in('overlap','deeper') for o in out))
for o in out:
    if o['new']: print('NEW',o['sev'],o['cat'],o['title'])
for o in out:
    if o['r1sev'] and o['r1sev'][0]!=o['sev']: print('SEVCHG',o['r1sev'][0],'->',o['sev'],o['title'])
