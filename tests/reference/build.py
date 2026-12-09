import json,collections,sys
root='/Users/sbroadaway/git/juice-shop/'
R=json.load(open(root+'rift-output.json'))['findings']
S=json.load(open(root+'snyk-code-output.json'))['runs'][0]['results']
def loc(x):
    l=x['locations'][0]['physicalLocation']; return l['artifactLocation']['uri'], l['region']['startLine']
# Rift index -> (category, class, snyk match keys "file:line" , note)
# match: 'overlap' (same flaw), 'deeper' (same location, Rift finds the higher-impact / root cause), 'rift' (Rift only), 'dup' (Rift duplicate)
M={
0:('rift','Code execution',[], 'No Snyk Code result in b2bOrder.js'),
1:('rift','Broken access control',[], 'Business-logic flaw: no taint source/sink pattern'),
2:('rift','Data exposure',[], ''),
3:('rift','Business logic',[], ''),
4:('rift','Broken access control',[], 'Snyk flagged only an error-message leak in this file'),
5:('rift','Broken access control',[], ''),
6:('deeper','Code execution',['routes/userProfile.js:54','routes/userProfile.js:16'], 'Snyk saw XSS / missing rate limit; Rift found eval() of the username → remote code execution'),
7:('rift','Business logic',[], ''),
8:('overlap','Injection & input handling',['routes/redirect.js:16'], 'Rift also traced the root cause to the substring allow-list in lib/insecurity.js'),
9:('rift','Authentication',[], ''),
10:('overlap','Injection & input handling',['routes/updateProductReviews.js:14'], 'Rift also found the missing ownership check'),
11:('rift','Business logic',[], ''),
12:('rift','Code execution',[], ''),
13:('rift','Data exposure',[], ''),
14:('overlap','Broken access control',['routes/fileServer.js:30','routes/keyServer.js:13','routes/logfileServer.js:13','routes/quarantineServer.js:13'], 'Snyk: 4 path-traversal hits; Rift: one finding on the real issue (unauthenticated access + weak null-byte allow-list)'),
15:('rift','Data exposure',[], ''),
16:('rift','Injection & input handling',[], 'NoSQL $where injection missed by Snyk Code'),
17:('rift','Injection & input handling',[], 'XXE missed by Snyk Code'),
18:('rift','Authentication',[], ''),
19:('rift','Business logic',[], ''),
20:('overlap','Injection & input handling',['routes/login.js:29'], ''),
21:('dup','Broken access control',[], 'Duplicate of the basket IDOR finding'),
22:('rift','Authentication',[], 'Login as any user with a spoofed header'),
23:('rift','Broken access control',[], ''),
24:('rift','Injection & input handling',[], 'NoSQL $where injection missed by Snyk Code'),
25:('overlap','Crypto & secrets',['lib/insecurity.js:21','lib/insecurity.js:22'], 'Snyk: 2 results; Rift: 1 consolidated finding'),
26:('deeper','Business logic',['routes/likeProductReviews.js:15','routes/likeProductReviews.js:25','routes/likeProductReviews.js:18','routes/likeProductReviews.js:35'], 'Same code: Snyk reports NoSQL injection; Rift reports the race condition and crash'),
27:('deeper','Broken access control',['routes/recycles.js:15'], 'Same endpoint: Snyk reports XSS; Rift reports unauthenticated bulk data access'),
28:('rift','Broken access control',[], ''),
29:('rift','Data exposure',[], ''),
30:('rift','Broken access control',[], ''),
31:('overlap','Authentication',['server.js:72'], 'Snyk: app-wide CSRF rule; Rift: the specific exploitable endpoint'),
32:('overlap','Injection & input handling',['routes/fileUpload.js:49','routes/fileUpload.js:37','routes/fileUpload.js:42'], 'Snyk: ZipSlip + 3 path-traversal hits; Rift: 1 finding'),
33:('rift','Broken access control',[], ''),
34:('rift','Data exposure',[], ''),
35:('overlap','Injection & input handling',['routes/profileImageUrlUpload.js:19','routes/profileImageUrlUpload.js:28','routes/profileImageUrlUpload.js:16','routes/profileImageUrlUpload.js:27'], 'Snyk: 5 results; Rift: 1 finding'),
36:('rift','Authentication',[], ''),
37:('overlap','Injection & input handling',['routes/search.js:14','routes/search.js:13'], ''),
38:('rift','Authentication',[], ''),
39:('dup','Injection & input handling',[], 'Duplicate of the order-tracking NoSQL finding'),
40:('rift','Crypto & secrets',[], 'Default admin accounts with weak passwords in seed data'),
}
assert len(M)==len(R)
used=set()
for k,(c,cl,keys,n) in M.items():
    used.update(keys)
prod=[x for x in S if not x['ruleId'].endswith('/test')]
test=[x for x in S if x['ruleId'].endswith('/test')]
# which snyk results are matched
snyk_only=[]; matched=0
for x in prod:
    f,l=loc(x); key=f'{f}:{l}'
    if key in used: matched+=1
    else: snyk_only.append(x)
lvl={'error':'High','warning':'Medium','note':'Low'}
rule_names={r['id']:r['shortDescription']['text'] for r in json.load(open(root+'snyk-code-output.json'))['runs'][0]['tool']['driver']['rules']}
out={'rift':[], 'snyk_only':[], 'snyk_total':len(S),'snyk_test':len(test),'snyk_prod':len(prod),'snyk_matched':matched,
     'snyk_levels':dict(collections.Counter(lvl[x['level']] for x in S)),
     'snyk_test_rules':dict(collections.Counter(rule_names[x['ruleId']] for x in test))}
for i,f in enumerate(R):
    c,cl,keys,n=M[i]
    out['rift'].append({'i':i,'title':f['title'],'sev':f['severity'],'cat':c,'cls':cl,'files':sorted({l['file_path'] for l in f['locations']}),'snyk':keys,'note':n,'desc':f['description'],'fix':f['fix_plan']})
for x in snyk_only:
    f,l=loc(x)
    out['snyk_only'].append({'rule':rule_names[x['ruleId']],'level':lvl[x['level']],'file':f,'line':l,'msg':x['message']['text']})
json.dump(out,open('data.json','w'),indent=1)
c=collections.Counter(r['cat'] for r in out['rift']); print(c)
print('rift sev',collections.Counter(r['sev'] for r in out['rift'] if r['cat']!='dup'))
print('rift-only sev',collections.Counter(r['sev'] for r in out['rift'] if r['cat']=='rift'))
print('cls',collections.Counter((r['cls'],r['cat']) for r in out['rift'] if r['cat']!='dup'))
print('snyk prod',len(prod),'matched',matched,'snyk-only',len(snyk_only))
print(collections.Counter(x['rule'] for x in out['snyk_only']))
print(collections.Counter(x['level'] for x in out['snyk_only']))
print(out['snyk_levels'], out['snyk_test_rules'])
