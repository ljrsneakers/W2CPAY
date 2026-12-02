param([Parameter(Mandatory=$true)][string]$Container)
$ErrorActionPreference='Stop';$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$source=Get-Content (Join-Path $root 'tests/sql/050_activation_revocation_health.sql');$marker=[Array]::IndexOf($source,'SET SESSION AUTHORIZATION sql050_revoker;')
if($marker-lt1){throw 'SQL050 concurrency marker missing'};$fixture=[IO.Path]::GetTempFileName()
try{
 Set-Content -LiteralPath $fixture -Value ($source[0..($marker-1)]+'COMMIT;')
 docker cp (Join-Path $root 'tests/sql/049_production_activation_attestation.sql') "${Container}:/tmp/049_production_activation_attestation.sql"|Out-Null;docker cp $fixture "${Container}:/tmp/revoke-base.sql"|Out-Null
 docker exec $Container psql -v ON_ERROR_STOP=1 -U postgres -d w2cpay -f /tmp/revoke-base.sql 1>$null;if($LASTEXITCODE-ne0){throw 'revocation fixture failed'}
 $aid=docker exec $Container psql -U postgres -d w2cpay -Atc "SELECT id FROM chain.chain_production_activation_attestations_v1 LIMIT 1";if(-not $aid){throw 'attestation fixture absent'}
 $q="SET SESSION AUTHORIZATION sql050_revoker;SELECT * FROM chain.revoke_production_activation_v1('$aid','concurrent independent emergency revocation',decode(repeat('d1',32),'hex'),decode(repeat('d2',32),'hex'));"
 $j1=Start-Job -ScriptBlock{param($c,$q)docker exec $c psql -v ON_ERROR_STOP=1 -U postgres -d w2cpay -Atc $q}-ArgumentList $Container,$q
 $j2=Start-Job -ScriptBlock{param($c,$q)docker exec $c psql -v ON_ERROR_STOP=1 -U postgres -d w2cpay -Atc $q}-ArgumentList $Container,$q
 Wait-Job $j1,$j2|Out-Null;$o1=(Receive-Job $j1)-join'';$o2=(Receive-Job $j2)-join''
 $o1=$o1-replace'^SET','';$o2=$o2-replace'^SET','';if($o1-notmatch'^([0-9a-f-]{36})\|REVOKED\|' -or $o2-notmatch'^([0-9a-f-]{36})\|REVOKED\|'){throw "concurrent revoke result invalid: $o1 / $o2"}
 $id1=$o1.Split('|')[0];$id2=$o2.Split('|')[0];if($id1-ne$id2){throw 'concurrent idempotent revoke returned different facts'}
 $count=docker exec $Container psql -U postgres -d w2cpay -Atc "SELECT count(*) FROM chain.chain_production_activation_revocations_v1 WHERE attestation_id='$aid'";if($count-ne'1'){throw "concurrent revoke fact count=$count"}
 Write-Output 'Production activation concurrent revocation: PASS'
}finally{Remove-Item -LiteralPath $fixture -Force -ErrorAction SilentlyContinue;Get-Job|Remove-Job -Force -ErrorAction SilentlyContinue}
