# Measures all three systems again with the corrected build (see Dockerfile).
#
#   powershell -ExecutionPolicy Bypass -File scripts\remeasure.ps1
#
# Everything goes to a new folder, results\fair. Older results and the old image are not touched.
# After an interruption, start it again: finished steps are skipped, a step that still runs is
# waited for. Failed steps are recorded in results\fair\failed and not repeated.
# -Reps, -Warmup, -Small, -Mid and -Large make a short trial run possible.
param(
  [int]$Reps = 100,
  [int]$Warmup = 10,
  [string]$Small = '1,4,16',
  [string]$Mid = '64',
  [string]$Large = '256',
  [string]$Name = 'fair'
)
$repo = Split-Path $PSScriptRoot -Parent
$r = Join-Path (Join-Path $repo 'results') $Name
$img = 'zkpauth:fair'
foreach ($d in 'done','failed','logs') { New-Item -ItemType Directory -Force (Join-Path $r $d) | Out-Null }

docker image inspect $img 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) {
  docker build -t $img $repo
  if ($LASTEXITCODE -ne 0) { 'The build failed, stopping.'; exit 1 }
}
# Record for which processor features the STARK was compiled.
docker create --name "$Name-info" $img /bin/bench | Out-Null
docker cp "$Name-info:/cpu-features.txt" (Join-Path $r 'cpu-features.txt') | Out-Null
docker rm "$Name-info" | Out-Null
if (-not (Select-String -Quiet 'avx2' (Join-Path $r 'cpu-features.txt'))) { 'The STARK was built without AVX2, stopping.'; exit 1 }

$all = 'groth16,plonk,stark'
# The limited device gets its keys from the normal run. The memory limit for Go makes its
# garbage collector work harder before the 256 MB are used up; it applies to every system.
$lim = @('--cpus','0.5','--memory','256m','--memory-swap','256m','-e','GOMEMLIMIT=230MiB')
$count = @('-reps',"$Reps",'-warmup',"$Warmup")
$limited = $count + @('-profile','limited')
$keysSmall = @('-keys','results/normal-small/keys')
$keysLarge = @('-keys','results/normal-large/keys')
$steps = @(
  @('sectest-stark',       @(), @('/bin/sectest','-system','stark','-out','results/security')),
  @('normal-small',        @(), (@('/bin/bench','-system',$all,'-m',"$Small,$Mid",'-out','results/normal-small') + $count)),
  @('limited-small',       $lim, (@('/bin/bench','-system',$all,'-m',$Small,'-out','results/limited-small') + $limited + $keysSmall)),
  @('limited-mid',         $lim, (@('/bin/bench','-system',$all,'-m',$Mid,'-out','results/limited-mid') + $limited + $keysSmall)),
  @('limited-stark-256',   $lim, (@('/bin/bench','-system','stark','-m','256','-out','results/limited-stark-256') + $limited)),
  @('limited-stark-1024',  $lim, (@('/bin/bench','-system','stark','-m','1024','-out','results/limited-stark-1024') + $limited)),
  @('normal-stark-1024',   @(), (@('/bin/bench','-system','stark','-m','1024','-out','results/normal-stark-1024') + $count)),
  @('normal-large',        @(), (@('/bin/bench','-system',$all,'-m',$Large,'-out','results/normal-large') + $count)),
  @('limited-groth16-large', $lim, (@('/bin/bench','-system','groth16','-m',$Large,'-out','results/limited-groth16-large') + $limited + $keysLarge)),
  @('limited-plonk-large', $lim, (@('/bin/bench','-system','plonk','-m',$Large,'-out','results/limited-plonk-large') + $limited + $keysLarge))
)
# PLONK at the large size is at the edge of 256 MB: in a check, single proofs fitted, but repeated
# ones did not. So its step above may end in "failed". These five single proofs show whether the
# device step alone fits. The log of each holds its peak memory in kB.
foreach ($i in 1..5) {
  $steps += ,@("limited-plonk-single-$i", ($lim + @('-e','GOMEMLIMIT=200MiB')),
    @('/bin/bench','-child','prove','-system','plonk','-threads','1','-dir',"results/normal-large/keys/plonk_m$Large"))
}
foreach ($s in $steps) {
  $step = $s[0]; $c = "zkp-$Name-$step"
  $ok = Join-Path (Join-Path $r 'done') $step; $bad = Join-Path (Join-Path $r 'failed') $step
  if ((Test-Path $ok) -or (Test-Path $bad)) { continue }
  $exists = docker ps -aq --filter "name=^$c`$"
  if (-not $exists) {
    "$(Get-Date -Format s) start $step"
    $opts = $s[1]; $cmd = $s[2]
    docker run -d --name $c @opts -v "${r}:/work/results" $img @cmd | Out-Null
    if ($LASTEXITCODE -ne 0) { "Could not start $step, stopping."; exit 1 }
  } else { "$(Get-Date -Format s) continue $step" }
  $code = docker wait $c
  if ($LASTEXITCODE -ne 0) { "Lost contact with Docker during $step. Start the script again."; exit 1 }
  docker logs $c 2>&1 | ForEach-Object { "$_" } | Out-File (Join-Path (Join-Path $r 'logs') "$step.txt") -Encoding utf8
  $state = docker inspect -f 'exit={{.State.ExitCode}} oom={{.State.OOMKilled}} started={{.State.StartedAt}} finished={{.State.FinishedAt}}' $c
  "$(Get-Date -Format s) end $step $state"
  if ("$code" -eq '0') { $state | Out-File $ok -Encoding utf8 } else { $state | Out-File $bad -Encoding utf8 }
}
"All steps are finished. Results: $r"
