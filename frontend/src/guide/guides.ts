/** How to save the logs, per place. Commands only read or copy, and each comes from the linked page. */

export type When = "hour" | "day" | "week" | "unsure";
export type Worry = "check" | "changed" | "slow" | "signin" | "ransom" | "leak";
export type Source = { label: string; url: string };
export type Step = {
  title: string;
  why: string;
  command?: string;
  note?: string;
  source?: Source;
  /** Shown only when the visitor picked one of these worries. */
  only?: Worry[];
  /** A log to give to the app. The other files are evidence to keep. */
  log?: boolean;
};
export type Guide = {
  id: string;
  name: string;
  about: string;
  /** What the visitor must type into the commands, such as a container name. */
  blank?: { label: string; example: string };
  protect: string[];
  steps: (when: When) => Step[];
  better: string;
  /** The log is probably deleted already when it started this long ago. */
  gone?: When[];
  tried: boolean;
};

export const CHECKED = "27 December 2026";
const HOURS: Record<When, number | null> = { hour: 3, day: 24, week: 168, unsure: null };
/** A little longer than the visitor's guess, because break-ins start before anyone notices. */
const since = (when: When) => (HOURS[when] ? ` --since ${HOURS[when]}h` : "");
const ago = (when: When) => (HOURS[when] ? ` --since "${HOURS[when]} hours ago"` : "");

const docker = (page: string, label: string): Source => ({
  label,
  url: `https://docs.docker.com/reference/cli/docker/${page}/`,
});
const man = (name: string): Source => ({
  label: `${name} manual`,
  url: `https://man7.org/linux/man-pages/man1/${name}.1.html`,
});

export const WORRIES: { id: Worry; name: string; first?: string; source?: Source }[] = [
  { id: "check", name: "I just want to check" },
  { id: "changed", name: "Something on my site changed", first: "Write down what changed and when you saw it. Do not repair it yet: the changed file is evidence." },
  { id: "slow", name: "It is slow or very busy", first: "Do not restart yet. Hidden programs, such as coin miners, disappear from view after a restart." },
  { id: "signin", name: "A sign-in or account I do not know", first: "From another, clean device, change the password of that account and sign out all its sessions." },
  {
    id: "ransom",
    name: "My files are locked, or there is a ransom note",
    first: "Disconnect the affected computers from the network now, but leave them on. Then read the official steps before anything else.",
    source: { label: "CISA: I've been hit by ransomware", url: "https://www.cisa.gov/stopransomware/ive-been-hit-ransomware" },
  },
  { id: "leak", name: "My data or keys were leaked", first: "Replace the leaked keys and passwords from a clean device. Then find out how they got out." },
];

/** For when nothing was recorded. Nobody can say what happened then, so the safe answer is to act. */
export const GONE = [
  "From a clean device, replace every key and password that the system could read. Make sure the old ones stop working.",
  "Remove accounts, team members and access keys that you do not know.",
  "Deploy again from a version of your code that you trust, not from what is running now.",
  "Update everything the project uses. For JavaScript, npm audit lists known weaknesses. For Python, pip-audit does.",
  "Keep new logs from today, and check them here in a few days. Someone who was inside often comes back.",
];

export const WHENS: { id: When; name: string }[] = [
  { id: "hour", name: "In the last hour" },
  { id: "day", name: "Today" },
  { id: "week", name: "This week" },
  { id: "unsure", name: "Earlier, or not sure" },
];

export const GUIDES: Guide[] = [
  {
    id: "docker",
    name: "Docker",
    about: "FastAPI, Node, Django or any other app in a container",
    blank: { label: "Name of your container", example: "web" },
    protect: [
      "Do not run docker compose down, docker rm or a new deploy yet. The log is deleted together with the container.",
      "If someone may still be inside, docker pause freezes the container and keeps everything in place.",
    ],
    steps: (when) => [
      {
        title: "Find the name of the container",
        why: "The list also shows containers that have stopped.",
        command: "docker ps --all",
        source: docker("container/ls", "docker ps"),
      },
      {
        title: "Save its log with times",
        why: "Many apps, FastAPI included, do not write the time of a request. Docker knows it.",
        command: `docker logs --timestamps${since(when)} {name} > {name}.log 2>&1`,
        source: docker("container/logs", "docker logs"),
        log: true,
      },
      {
        title: "With Docker Compose: save all services at once",
        why: "The proxy in front of your app, such as Nginx or Caddy, often recorded more than the app did.",
        command: `docker compose logs --timestamps --no-color${since(when)} > all-services.log`,
        note: "Run it in the folder of your compose file. You can then skip the step above.",
        source: docker("compose/logs", "docker compose logs"),
        log: true,
      },
      {
        title: "List the running programs",
        why: "A program you never installed is a strong clue.",
        command: "docker top {name} > running-programs.txt",
        source: docker("container/top", "docker top"),
        only: ["slow", "changed", "check"],
      },
      {
        title: "List the files that changed",
        why: "A means added, C changed, D deleted. Look for scripts you did not write.",
        command: "docker diff {name} > changed-files.txt",
        source: docker("container/diff", "docker diff"),
      },
      {
        title: "Keep a copy of the container",
        why: "After this copy you can repair and redeploy without losing evidence.",
        command: "docker commit {name} evidence-copy",
        note: "Volumes are not included. Do not upload this copy to a public registry: it can contain passwords.",
        source: docker("container/commit", "docker commit"),
      },
    ],
    better: "Next time, send logs to a place outside the container, so that a redeploy or an intruder cannot delete them.",
    tried: true,
  },
  {
    id: "vercel",
    name: "Vercel",
    about: "Next.js and other projects hosted on Vercel",
    blank: { label: "Name of your project", example: "my-site" },
    protect: [
      "Be quick. Vercel keeps runtime logs for 1 hour on Hobby, 1 day on Pro and 3 days on Enterprise.",
      "Do not delete the deployment. You may need to compare it with your code.",
    ],
    gone: ["day", "week", "unsure"],
    steps: () => [
      {
        title: "Save the requests",
        why: "They show who asked for which page, and how the server answered.",
        command:
          "npx vercel logs requests --project {name} --environment production --since 1h --limit 10000 --json --records-only > requests.log",
        note: "On Pro use 24h instead of 1h, on Enterprise 72h.",
        source: { label: "vercel logs", url: "https://vercel.com/docs/cli/logs" },
        log: true,
      },
      {
        title: "Save the messages of your functions",
        why: "Errors here often show which part of the code was attacked.",
        command:
          "npx vercel logs runtime --project {name} --environment production --since 1h --limit 10000 --json --records-only > functions.log",
        source: { label: "How long logs are kept", url: "https://vercel.com/docs/logs/runtime" },
        log: true,
      },
      {
        title: "Look at the activity of your team",
        why: "Open Activity in the dashboard. Look for deployments, new members or settings you do not recognise.",
        source: { label: "Vercel activity log", url: "https://vercel.com/docs/activity-log" },
      },
    ],
    better: "Next time, add a drain that sends logs to storage you control, so you can look back further than your plan allows.",
    tried: false,
  },
  {
    id: "web-server",
    name: "Nginx or Apache",
    about: "A website on your own server",
    protect: [
      "Do not reinstall or clean the server yet.",
      "Old logs are deleted after some days or weeks, so copy them first.",
    ],
    steps: () => [
      {
        title: "Nginx: pack the logs, old ones included",
        why: "The access log has one line for every request, which is where most web attacks show.",
        command: "sudo tar czf web-logs.tar.gz /var/log/nginx",
        note: "Your own setup can use another folder. Look for access_log in the Nginx settings.",
        source: { label: "Nginx log settings", url: "https://nginx.org/en/docs/http/ngx_http_log_module.html" },
        log: true,
      },
      {
        title: "Apache: pack the logs, old ones included",
        why: "The folder is /var/log/apache2 on Debian and Ubuntu, and /var/log/httpd on Red Hat and Fedora.",
        command: "sudo tar czf web-logs.tar.gz /var/log/apache2",
        source: { label: "Apache log files", url: "https://httpd.apache.org/docs/2.4/logs.html" },
        log: true,
      },
      {
        title: "Save the system log too",
        why: "It shows whether somebody signed in to the server itself.",
        command: "sudo journalctl --no-pager --output short-iso --since \"168 hours ago\" > system.log",
        source: man("journalctl"),
        log: true,
      },
    ],
    better: "Next time, keep at least 90 days of logs on another machine.",
    tried: false,
  },
  {
    id: "linux",
    name: "Linux server",
    about: "A virtual server, a home server or a Raspberry Pi",
    protect: [
      "Do not restart yet. Running programs and temporary files would be lost.",
      "Save the files on another computer if you can. An intruder with administrator rights can change logs.",
    ],
    steps: (when) => [
      {
        title: "Save the system log",
        why: "Sign-ins, new accounts and commands run with sudo are all in here.",
        command: `sudo journalctl --no-pager --output short-iso${ago(when)} > system.log`,
        source: man("journalctl"),
        log: true,
      },
      {
        title: "Without journalctl: copy the sign-in log",
        why: "It is auth.log on Debian and Ubuntu, and secure on Red Hat and Fedora.",
        command: "sudo tar czf sign-ins.tar.gz /var/log/auth.log*",
        source: man("tar"),
        log: true,
      },
      {
        title: "List the running programs, busiest first",
        why: "Look for names you do not know at the top of the list.",
        command: "ps aux --sort=-%cpu > running-programs.txt",
        source: man("ps"),
        only: ["slow", "changed", "check"],
      },
      {
        title: "List past sign-ins",
        why: "Compare the addresses and times with your own. Newer systems no longer have this command. If it is not found, skip it: the log above holds the sign-ins too.",
        command: "last -F > past-sign-ins.txt",
        source: man("last"),
        only: ["signin", "changed", "leak", "check"],
      },
    ],
    better: "Next time, send a copy of the logs to a second machine and turn off password sign-in for SSH.",
    tried: true,
  },
  {
    id: "windows",
    name: "Windows",
    about: "A PC or a Windows server",
    protect: [
      "Do not reset the PC or clear Event Viewer yet.",
      "Even if the log was cleared, save it: deleted records can sometimes still be read from the file.",
    ],
    steps: () => [
      {
        title: "Open a terminal as administrator and make a folder",
        why: "Right-click the Start button and choose Terminal (Admin). The Security log needs these rights.",
        command: "mkdir C:\\evidence",
      },
      {
        title: "Save the Security log",
        why: "Sign-ins, failed passwords, new accounts and cleared logs.",
        command: "wevtutil epl Security C:\\evidence\\security.evtx",
        source: {
          label: "wevtutil",
          url: "https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil",
        },
        log: true,
      },
      {
        title: "Save the System log",
        why: "New services, which intruders use to start again after a restart.",
        command: "wevtutil epl System C:\\evidence\\system.evtx",
        log: true,
      },
      {
        title: "Save the PowerShell log",
        why: "Many attacks run their commands in PowerShell.",
        command: 'wevtutil epl "Microsoft-Windows-PowerShell/Operational" C:\\evidence\\powershell.evtx',
        log: true,
      },
      {
        title: "Save the Sysmon log, if you have it",
        why: "It gives the most detail by far. An error here only means that Sysmon is not installed.",
        command: 'wevtutil epl "Microsoft-Windows-Sysmon/Operational" C:\\evidence\\sysmon.evtx',
        log: true,
      },
    ],
    better: "Next time, install Sysmon, a free tool from Microsoft that records which program started which.",
    tried: false,
  },
  {
    id: "kubernetes",
    name: "Kubernetes",
    about: "Pods in a cluster",
    blank: { label: "Name of your pod", example: "web-7d4b9" },
    protect: ["Do not delete the pod or restart the deployment yet. The log goes away with the pod."],
    steps: (when) => [
      {
        title: "Save the log of the pod",
        why: "All containers of the pod, with times.",
        command: `kubectl logs {name} --all-containers=true --timestamps=true${since(when)} > pod.log`,
        source: { label: "kubectl logs", url: "https://kubernetes.io/docs/reference/kubectl/generated/kubectl_logs/" },
        log: true,
      },
      {
        title: "Save the log from before the last restart",
        why: "An attack can crash the app, and then the useful lines are in the earlier log.",
        command: "kubectl logs {name} --all-containers=true --timestamps=true --previous > pod-before.log",
        note: "An error here only means that the pod never restarted.",
        log: true,
      },
    ],
    better: "Next time, collect logs outside the cluster and turn on the audit log of the cluster.",
    tried: false,
  },
  {
    id: "other",
    name: "Somewhere else",
    about: "Another host, a firewall, a cloud service",
    protect: ["Find out how long your provider keeps logs, and export them before that time is over."],
    steps: () => [
      {
        title: "Look for one of these in your provider's dashboard",
        why: "Access log, request log, sign-in log, audit log or activity log. The access log is the best start for a website.",
      },
      {
        title: "Export it as text or as JSON with one record per line",
        why: "Lines the app does not recognise are still kept, but it understands less of them. The report will say so.",
        log: true,
      },
      {
        title: "Ask support for it",
        why: "Many hosts can send logs they do not show. Tell them you suspect a break-in, and give the dates.",
      },
    ],
    better: "Next time, choose a plan or a tool that keeps logs for at least 90 days.",
    tried: false,
  },
];

/** Put the visitor's own name into a command, without anything a terminal could run. */
export const fill = (command: string, guide: Guide, name: string): string =>
  command.replaceAll("{name}", name.replace(/[^\w.-]/g, "") || guide.blank?.example || "name");
