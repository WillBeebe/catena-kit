# Run the nine-project dashboard

Use nine sibling checkouts, Go 1.26 or newer, Bash and Python 3. The commands below create a new directory, download the public sources and prefetch the pinned Go dependencies. Review the repositories before you run their demos. Each demo executes local Go code with your account's permissions.

```bash
mkdir agent-demo && cd agent-demo
for project in vestigium forum probatio pactum posta speculum fabrica legatus concordia
do
  git clone "https://github.com/WillBeebe/$project.git" || exit 1
done
(cd speculum && GOWORK=off go mod download) || exit 1
```

If you already have the checkouts and dependencies, start here from the parent directory.

```bash
bash legatus/scripts/ecosystem-demo.sh
```

The script runs each project's demo, checks the JSON and prints the location of a standalone HTML file. Open it locally. Search by project name, filter the reports and expand a result to see the supporting data. All nine projects run with synthetic examples. A matching build or a negotiated policy on this page describes a demo run.

To choose where to write the files, use a fresh directory outside the repositories.

```bash
output="$(mktemp -d)"
bash legatus/scripts/ecosystem-demo.sh --root "$PWD" --out-dir "$output"
```

## Try a single project first

From the Legatus checkout, capture one report and render it without the other eight projects.

```bash
output="$(mktemp -d)"
go run ./cmd/legatus demo > "$output/legatus.json"
go run ./cmd/legatus render -strict -out "$output/dashboard.html" "$output/legatus.json"
echo "$output/dashboard.html"
```

The script uses the local Go toolchain and disables module downloads by default. If a dependency is missing, run the prefetch step while online. Reports and the HTML contain the supplied summaries and evidence. Keep private reports local and review the contents before sharing them.

See the [roadmap and report format](https://github.com/WillBeebe/nexum/blob/main/docs/ECOSYSTEM_ROADMAP.md) for the next milestones.
