param([Parameter(Mandatory=$true)][string]$Container)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$sql045=Get-Content (Join-Path $root 'tests/sql/045_tron_discovery_safe_promotion.sql')
$marker=[Array]::IndexOf($sql045,'-- A deterministic malformed next-window fact is terminally BLOCKED.  The')
if($marker -lt 1){throw 'SQL045 fixture marker missing'}
$fixture=[System.IO.Path]::GetTempFileName()
try {
 Set-Content -LiteralPath $fixture -Value ($sql045[0..($marker-1)] + 'COMMIT;')
 docker cp $fixture "${Container}:/tmp/sql045-concurrency-base.sql"
 docker cp (Join-Path $root 'tests/sql/046_tron_promotion_concurrency_setup.sql') "${Container}:/tmp/sql046.sql"
 docker exec $Container psql -v ON_ERROR_STOP=1 -U postgres -d w2cpay -f /tmp/sql045-concurrency-base.sql | Out-Null
 if($LASTEXITCODE -ne 0){throw 'concurrency base fixture failed'}
 docker exec $Container psql -v ON_ERROR_STOP=1 -U postgres -d w2cpay -f /tmp/sql046.sql | Out-Null
 if($LASTEXITCODE -ne 0){throw 'concurrency fixture failed'}
 # Test-only direct privilege lets session A acquire exactly the same asset-row
 # lock before entering the SECURITY DEFINER commit. It is revoked below.
 docker exec $Container psql -v ON_ERROR_STOP=1 -U postgres -d w2cpay -c 'GRANT SELECT,UPDATE ON chain.chain_assets TO sql045_promoter' | Out-Null
 $q1="SET SESSION AUTHORIZATION sql045_promoter; BEGIN; SELECT 1 FROM chain.chain_assets WHERE id='45000000-0000-7000-8000-000000000002' FOR UPDATE; SELECT pg_sleep(4); SELECT * FROM chain.commit_tron_discovery_promotion_v1('46000000-0000-7000-8000-000000000007','46000000-0000-7000-8000-0000000000a1',1); COMMIT;"
 $q2="SET SESSION AUTHORIZATION sql045_promoter; SELECT * FROM chain.commit_tron_discovery_promotion_v1('46000000-0000-7000-8000-000000000008','46000000-0000-7000-8000-0000000000a2',1);"
 $j1=Start-Job -ScriptBlock {param($c,$q) docker exec $c psql -v ON_ERROR_STOP=1 -U postgres -d w2cpay -Atc $q} -ArgumentList $Container,$q1
 $seen=$false
 for($i=0;$i -lt 30;$i++){Start-Sleep -Milliseconds 200; $n=docker exec $Container psql -U postgres -d w2cpay -Atc "SELECT count(*) FROM pg_stat_activity WHERE query LIKE '%pg_sleep(4)%' AND state='active'"; if([int]$n -gt 0){$seen=$true;break}}
 if(-not $seen){throw 'session A lock phase was not observed'}
 $j2=Start-Job -ScriptBlock {param($c,$q) docker exec $c psql -v ON_ERROR_STOP=1 -U postgres -d w2cpay -Atc $q} -ArgumentList $Container,$q2
 Start-Sleep -Milliseconds 800
 if($j2.State -ne 'Running'){throw 'session B did not wait on the per-asset serialization lock'}
 Wait-Job $j1,$j2 | Out-Null
 $o1=(Receive-Job $j1) -join "`n"; $o2=(Receive-Job $j2) -join "`n"
 if($o1 -notmatch 'PROMOTED\|0\|0\|95000001'){throw "session A result invalid: $o1"}
 if($o2 -notmatch 'BLOCKED\|0\|0\|'){throw "session B result invalid: $o2"}
 $state=docker exec $Container psql -U postgres -d w2cpay -Atc "SELECT string_agg(status,',' ORDER BY aggregation_id),count(*) FILTER(WHERE promoted_through_block=95000001),count(*) FILTER(WHERE status='BLOCKED' AND blocked_reason_code='INVALID_OR_CONFLICTING_EVIDENCE'),(SELECT count(*) FROM chain.blockchain_transactions WHERE block_number IN(95000001,95000002)) FROM chain.chain_discovery_promotions_v1 WHERE id::text LIKE '46000000-%'"
 if($state -ne 'PROMOTED,BLOCKED|1|1|0'){throw "concurrent final state invalid: $state"}
 Write-Output 'TRON promotion two-session serialization: PASS'
} finally {
 docker exec $Container psql -U postgres -d w2cpay -c 'REVOKE SELECT,UPDATE ON chain.chain_assets FROM sql045_promoter' 2>$null | Out-Null
 Remove-Item -LiteralPath $fixture -Force -ErrorAction SilentlyContinue
 Get-Job | Remove-Job -Force -ErrorAction SilentlyContinue
}
