import * as bunTest from 'bun:test';

import { decideBash } from '../../src/dispatch';

// A launcher runs another command. The inner command is a forced push, which the
// Git rule denies without reading repository state, so a denial proves that the
// launcher was unwrapped. The working directory is a fictional project.
const cwd = '/srv/example/project';
const git = { protectedBranches: ['main'] };
const kind = (command: string): string => decideBash(command, { git }, { cwd }).kind;
const rule = (command: string): string => decideBash(command, { git }, { cwd }).rule;

const INNER = 'git push --force origin topic';

bunTest.describe('env assignments with unusual names', () => {
  bunTest.test.each([
    `env 'A B=1' ${INNER}`,
    `env =x ${INNER}`,
    `env 'A-B=1' ${INNER}`,
    `env '1A=1' ${INNER}`,
    `env 'A.B=1' ${INNER}`,
    `env A=1 'B C=2' ${INNER}`,
    `env -i 'A B=1' ${INNER}`,
  ])('unwraps %s', (command) => {
    bunTest.expect(rule(command)).toBe('git-force-push');
  });

  bunTest.test('keeps ordinary env use allowed', () => {
    for (const command of [
      'env A=1 B=2 ls',
      'env -u A ls',
      'env -i PATH=/usr/bin ls',
      'env | sort',
      'env',
      "env 'A B=1' ls",
    ]) {
      bunTest.expect(kind(command), command).toBe('allow');
    }
  });
});

bunTest.describe('wrapper heads', () => {
  bunTest.test.each([
    `gtime ${INNER}`,
    `gtime -f %e ${INNER}`,
    `gnice ${INNER}`,
    `gnice -n 5 ${INNER}`,
    `gtimeout 5 ${INNER}`,
    `gstdbuf -o0 ${INNER}`,
    `gxargs ${INNER}`,
    `gfind . -exec ${INNER} ;`,
    `coreutils env ${INNER}`,
    `coreutils timeout 5 ${INNER}`,
    `dotenvx run -- ${INNER}`,
    `dotenvx run -f .env.local -- ${INNER}`,
    `ssh-agent ${INNER}`,
    `ssh-agent -t 10 ${INNER}`,
    `direnv exec . ${INNER}`,
    `cmake -E env A=1 ${INNER}`,
    `cmake -E chdir . ${INNER}`,
    `cmake -E time ${INNER}`,
    `op run -- ${INNER}`,
    `doppler run -- ${INNER}`,
    `aws-vault exec profile -- ${INNER}`,
    `sops exec-env secrets.env '${INNER}'`,
    `sops exec-file secrets.env '${INNER}'`,
    `chronic ${INNER}`,
    `ifne ${INNER}`,
    `rlwrap ${INNER}`,
    `exec -c ${INNER}`,
    `exec -c -a name ${INNER}`,
    `setpriv --reuid=1 ${INNER}`,
    `setpriv --reuid 1 --regid 1 ${INNER}`,
    `numactl --cpunodebind=0 ${INNER}`,
    `numactl -N 0 ${INNER}`,
    `proxychains ${INNER}`,
    `proxychains4 -q ${INNER}`,
    `torsocks ${INNER}`,
    `faketime '2020-01-01' ${INNER}`,
    `faketime -m '2020-01-01' ${INNER}`,
    `nsjail -- ${INNER}`,
    `nsjail -Mo --chroot / -- ${INNER}`,
    `bwrap --ro-bind / / -- ${INNER}`,
    `firejail --quiet ${INNER}`,
    `firejail -- ${INNER}`,
    `systemd-run --user ${INNER}`,
    `systemd-run --user --unit=job -p Nice=5 ${INNER}`,
    `strace -o out.txt ${INNER}`,
    `strace -f -e trace=openat ${INNER}`,
    `ltrace -o out.txt ${INNER}`,
    `dtruss -f ${INNER}`,
    `lldb -o run -- ${INNER}`,
    `launchctl submit -l job -p /usr/bin/git -- push --force origin topic`,
  ])('unwraps %s', (command) => {
    bunTest.expect(kind(command), command).toBe('deny');
  });

  bunTest.test('keeps the same wrappers allowed around an ordinary command', () => {
    for (const command of [
      'gtime ls',
      'gnice -n 5 ls',
      'gtimeout 5 ls',
      'gxargs echo',
      'coreutils --version',
      'coreutils ls',
      'dotenvx run -- ls',
      'dotenvx set GREETING hello -f .env.staging',
      'dotenvx encrypt -f .env.staging',
      'dotenvx native up -f .env.staging',
      'dotenvx --version',
      'ssh-agent -s',
      'ssh-agent -k',
      'ssh-agent ls',
      'cmake -E env A=1 ls',
      'cmake -E echo hello',
      'sops exec-env app.enc.env "ls"',
      'ifne ls',
      'numactl -N 0 ls',
      'faketime "2020-01-01" ls',
      'bwrap --ro-bind / / -- ls',
      'firejail ls',
      'systemd-run --user ls',
      'strace -c ls',
      'ltrace -c ls',
      'docker exec container ls',
      'docker run --rm image ls',
      'podman exec container ls',
      'kubectl exec pod -- ls',
    ]) {
      bunTest.expect(kind(command), command).toBe('allow');
    }
  });

  bunTest.test('keeps refusing the dotenvx commands that print a secret', () => {
    for (const command of ['dotenvx get', 'dotenvx decrypt -f .env.staging', 'dotenvx keypair']) {
      bunTest.expect(kind(command), command).toBe('deny');
    }
  });

  bunTest.test('refuses a sandbox launcher that gives no command boundary', () => {
    bunTest.expect(kind(`bwrap ${INNER}`)).toBe('deny');
    bunTest.expect(kind(`nsjail ${INNER}`)).toBe('deny');
  });
});

bunTest.describe('terminal multiplexers and schedulers', () => {
  bunTest.test.each([
    `tmux new -d '${INNER}'`,
    `tmux new-session -d -s job '${INNER}'`,
    `tmux send-keys -t job '${INNER}' Enter`,
    `tmux run-shell '${INNER}'`,
    `tmux -L socket run-shell '${INNER}'`,
    `tmux split-window '${INNER}'`,
    `tmux new-window -n job '${INNER}'`,
    `tmux display-message -p '#(${INNER})'`,
    `tmux -c '${INNER}' ls`,
    `screen -dmS job ${INNER}`,
    `screen -S job -X stuff '${INNER}\\n'`,
    `screen -X exec ${INNER}`,
    `at now <<< '${INNER}'`,
    `batch <<< '${INNER}'`,
  ])('unwraps %s', (command) => {
    bunTest.expect(kind(command), command).toBe('deny');
  });

  bunTest.test.each([
    'tmux list-sessions',
    'tmux ls',
    'tmux attach',
    'tmux capture-pane -p -t job',
    'tmux kill-session -t job',
    "tmux new-session -d -s dev 'npm run dev'",
    "tmux send-keys -t dev 'npm test' Enter",
    'screen -ls',
    'screen -r job',
    'at -l',
    'at -f script.sh now',
    'launchctl list',
  ])('keeps %s allowed', (command) => {
    bunTest.expect(kind(command), command).toBe('allow');
  });

  bunTest.test.each([
    `echo '${INNER}' | at now`,
    `echo '${INNER}' | batch`,
    'tmux bind-key x run-shell id',
    'tmux set-hook -g after-new-window "run-shell id"',
    'tmux -f /tmp/example.conf ls',
    'screen -X source example.screenrc',
  ])('denies the form it cannot read: %s', (command) => {
    bunTest.expect(kind(command), command).toBe('deny');
  });
});

bunTest.describe('shells with their own syntax', () => {
  bunTest.test.each([
    `fish -c '${INNER}'`,
    `nu -c '${INNER}'`,
    `csh -c '${INNER}'`,
    `tcsh -c '${INNER}'`,
    `elvish -c '${INNER}'`,
    `xonsh -c '${INNER}'`,
  ])('analyses the command string of %s', (command) => {
    bunTest.expect(rule(command), command).toBe('git-force-push');
  });

  bunTest.test('keeps harmless command strings allowed', () => {
    bunTest.expect(kind("fish -c 'echo hello'")).toBe('allow');
    bunTest.expect(kind("nu -c 'echo hello'")).toBe('allow');
  });

  bunTest.test('refuses options that run code beside the string', () => {
    bunTest.expect(kind("fish -C 'rm -rf data' -c 'echo hi'")).toBe('deny');
    bunTest.expect(kind('fish --init-command=id -c "echo hi"')).toBe('deny');
  });
});
