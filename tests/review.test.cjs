const test=require('node:test')
const assert=require('node:assert/strict')
const html=require('node:fs').readFileSync('docs/review.html','utf8')
const compare=require('node:vm').runInNewContext(html.split('<script>')[1].split('</script>')[0]+';compare')
const x={rule_id:'A',severity:'LOW',line:1}
const report=(...findings)=>({app_name:'demo',scan_modes:['static'],owasp_edition:2025,incomplete:false,summary:{total_issues:findings.length},findings})
test('preserve duplicates and distinguish line changes',()=>{
  const rows=compare(report(x,x),report(x,{...x,line:2}))
  assert.deepEqual(Array.from(rows,r=>r[0]),['Unchanged','New','No longer reported'])
})
test('reject incomplete, mismatched or inconsistent inputs',()=>{
  for(const patch of [{incomplete:true},{app_name:'other'},{scan_modes:[]},{owasp_edition:2021},{summary:{total_issues:1}}])
    assert.throws(()=>compare(report(),{...report(),...patch}))
})
test('empty reports',()=>assert.equal(compare(report(),report()).length,0))
test('pair exact duplicates first and show changes without counting removals',()=>{
  const low={...x,fingerprint:'wv1-'+'f'.repeat(32)}
  const high={...low,severity:'HIGH'}
  const promoted={...low,status:'confirmed'}
  const rows=compare(report(high,low),report(promoted,high))
  assert.deepEqual(Array.from(rows,r=>r[0]),['Changed','Unchanged'])
  assert.equal(compare(report(x),report(low))[0][0],'Unchanged')
  assert.equal(compare(report(low),report({...low,confidence:'HIGH'}))[0][0],'Changed')
  assert.throws(()=>compare(report(low),report({...low,fingerprint:'other'})))
  assert.equal(compare(report(low),report({...low,rule_id:'different'}))[0][0],'New')
})
test('a policy that was left out cannot be reported as resolved',()=>{
  const policy=(name,state='matched')=>({rule_id:name,cwe:'CWE-1',name,state,evaluated:1,
    failed_rows:state==='matched'?[]:[1],invalid_rows:[]})
  const selected=(rows,...findings)=>({...report(...findings),scan_modes:['control-tests'],control_results:rows})
  const mismatch=selected([policy('A','mismatch')],{...x,source:'CONTROL'})
  const match=selected([policy('A')])
  assert.equal(compare(mismatch,match)[0][0],'No longer reported')
  for(const rows of [[],[policy('B')],[policy('A'),policy('A')],[policy('A','mismatch')],
                      [{...policy('A'),evaluated:2}],[policy('A','incomplete')]])
    assert.throws(()=>compare(mismatch,selected(rows)))
  assert.throws(()=>compare(match,{...match,observation_signature:'verified'}))
  assert.throws(()=>compare(match,{...match,review_documents_required:true}))
  assert.equal(compare(selected([policy('A'),policy('B')]),selected([policy('B'),policy('A')])).length,0)
})
test('large duplicate inventories keep multiplicity',()=>{
  const rows=Array(10000).fill(x)
  assert.equal(compare(report(...rows),report(...rows)).filter(r=>r[0]==='Unchanged').length,10000)
})
test('storage reports require complete readback counts and comparable store scope',()=>{
  const review=(stores,usable)=>({
    ...report(),scan_modes:['control-tests','protection-events','storage-readback'],
    control_results:[{name:'protection_commit',rule_id:'WV-CTRL-325',cwe:'CWE-325',
      evaluated:2,state:'matched',failed_rows:[],invalid_rows:[],
      storage_readback:{stores,required:2*stores,usable,incomplete_rows:[]}}]
  })
  assert.equal(compare(review(2,4),review(2,4)).length,0)
  assert.throws(()=>compare(review(2,4),review(2,3)))
  assert.throws(()=>compare(review(2,4),review(1,2)))
})
