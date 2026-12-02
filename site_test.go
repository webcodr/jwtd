package main

import (
	"fmt"
	"image"
	_ "image/png"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func readWebsiteFile(t *testing.T, elements ...string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(elements...))
	if err != nil {
		t.Fatalf("reading website file %s: %v", filepath.Join(elements...), err)
	}
	return string(data)
}

var (
	selfClosingVoid = regexp.MustCompile(`\s*/>`)
	whitespaceRun   = regexp.MustCompile(`\s+`)
	whitespaceGT    = regexp.MustCompile(`\s*>\s*`)
	whitespaceLT    = regexp.MustCompile(`\s+<`)
)

// normalizeMarkup canonicalizes HTML whitespace and self-closing void
// elements so the copy/content contracts match regardless of formatter
// reflows: line wrapping, attribute splitting, whitespace around tag
// delimiters, and "<tag />" versus "<tag>". Both the document and the
// expected marker are passed through it before comparison.
func normalizeMarkup(s string) string {
	s = selfClosingVoid.ReplaceAllString(s, ">")
	s = whitespaceRun.ReplaceAllString(s, " ")
	s = whitespaceGT.ReplaceAllString(s, ">")
	s = whitespaceLT.ReplaceAllString(s, "<")
	return strings.TrimSpace(s)
}

func TestWebsiteContentContract(t *testing.T) {
	if got, want := readWebsiteFile(t, "site", "CNAME"), "jwtd.sh\n"; got != want {
		t.Fatalf("site/CNAME must be exactly %q, got %q", want, got)
	}

	index := readWebsiteFile(t, "site", "index.html")
	normalizedIndex := normalizeMarkup(index)
	for label, required := range map[string]string{
		"canonical URL":     `<link rel="canonical" href="https://jwtd.sh/">`,
		"content security":  `default-src 'none'`,
		"skip link":         `href="#main-content"`,
		"header landmark":   `<header class="site-header">`,
		"main landmark":     `<main id="main-content">`,
		"output specimen":   `<figure class="specimen"><figcaption class="specimen-caption">`,
		"Twitter image alt": `<meta name="twitter:image:alt" content="jwtd terminal output: decode JWTs, verify JWS signatures, and decrypt JWEs">`,
		"verification link": `href="https://github.com/webcodr/jwtd#from-releases"`,
		"hero install":      `<p class="hero-install-method" id="hero-install-method">`,
		"capabilities":      `id="capabilities"`,
		"installation":      `id="install"`,
		"usage":             `id="usage"`,
		"key formats":       `id="key-formats"`,
		"release security":  `id="release-security"`,
		"footer landmark":   `<footer class="site-footer">`,
		"local stylesheet":  `href="/styles.css"`,
		"local script":      `src="/script.js"`,
		"local favicon":     `href="/favicon.svg"`,
		"favicon fallback":  `href="/favicon.ico"`,
		"apple touch icon":  `href="/apple-touch-icon.png"`,
		"structured data":   `<script type="application/ld+json">`,
		"Open Graph image":  `<meta property="og:image" content="https://jwtd.sh/og.png">`,
		"Twitter card":      `<meta name="twitter:card" content="summary_large_image">`,
		"FAQ accordion":     `<summary><h3>Does jwtd send my token anywhere?</h3></summary>`,
		"release version":   `<p class="panel-kicker">Latest release: <a href="https://github.com/webcodr/jwtd/releases/latest">__VERSION__</a></p>`,
		"specimen tabs":     `data-specimen-tabs`,
		"install controls":  `data-install-tabs`,
		"install methods":   `data-install-method="macos"`,
		"install panels":    `data-install-panel="macos"`,
	} {
		if !strings.Contains(normalizedIndex, normalizeMarkup(required)) {
			t.Errorf("site/index.html is missing %s marker %q", label, required)
		}
	}
	for _, forbidden := range []string{"<style", "style=", "<script>", `role="tablist"`, `role="tab"`, `role="tabpanel"`, `aria-selected=`} {
		if strings.Contains(index, forbidden) {
			t.Errorf("site/index.html must not contain static enhancement marker %q", forbidden)
		}
	}

	styles := readWebsiteFile(t, "site", "styles.css")
	// The synthwave palette: neon over deep violet ink. --pink is site chrome
	// only; the six syntax colors below it are the CLI's own and are mapped
	// onto .token-* by the next block.
	background := "#120826"
	for name, color := range map[string]string{
		"background":      background,
		"deep background": "#0b0518",
		"surface":         "#1c0f36",
		"text":            "#f2e9ff",
		"muted text":      "#c3b0e0",
		"comment":         "#a08cbd",
		"pink":            "#ff45c8",
		"blue":            "#6d8cff",
		"cyan":            "#5fdcff",
		"green":           "#7df58f",
		"yellow":          "#ffc95c",
		"magenta":         "#c98cff",
		"red":             "#ff5f7d",
	} {
		if !strings.Contains(styles, color) {
			t.Errorf("site/styles.css is missing synthwave %s token %s", name, color)
		}
	}
	// A theme-color that drifts from the page background shows as a seam
	// between browser chrome and the page on mobile.
	if themeColor := fmt.Sprintf(`<meta name="theme-color" content=%q>`, background); !strings.Contains(normalizedIndex, normalizeMarkup(themeColor)) {
		t.Errorf("site/index.html theme-color must match the page background %s", background)
	}
	for class, token := range map[string]string{
		".token-key":     "var(--blue)",
		".token-string":  "var(--green)",
		".token-number":  "var(--yellow)",
		".token-boolean": "var(--magenta)",
		".token-null":    "var(--red)",
		".token-label":   "var(--cyan)",
	} {
		if !strings.Contains(styles, class) || !strings.Contains(styles, token) {
			t.Errorf("site/styles.css must preserve CLI syntax mapping %s -> %s", class, token)
		}
	}

	for _, asset := range []string{"styles.css", "script.js", "favicon.svg", "favicon.ico", "apple-touch-icon.png", "robots.txt", "sitemap.xml", "og.png"} {
		if _, err := os.Stat(filepath.Join("site", asset)); err != nil {
			t.Errorf("local asset site/%s must exist: %v", asset, err)
		}
	}

	// Test files must stay outside site/, which is deployed verbatim to GitHub Pages.
	matches, err := filepath.Glob(filepath.Join("site", "*.test.js"))
	if err != nil {
		t.Fatalf("checking site/ for test files: %v", err)
	}
	if len(matches) > 0 {
		t.Errorf("test files must not live under site/ (deployed verbatim): %v", matches)
	}

	// Every copy button must carry an accessible name distinguishing which command it copies.
	copyButtonRe := regexp.MustCompile(`<button\b[^>]*data-copy-target="[^"]+"[^>]*>`)
	copyButtons := copyButtonRe.FindAllString(normalizedIndex, -1)
	if len(copyButtons) == 0 {
		t.Error("site/index.html must contain copy buttons")
	}
	for _, btn := range copyButtons {
		if !strings.Contains(btn, `aria-label="Copy `) {
			t.Errorf("copy button must carry a descriptive aria-label, got %s", btn)
		}
	}
}

func TestWebsiteDecodeExample(t *testing.T) {
	index := readWebsiteFile(t, "site", "index.html")
	match := regexp.MustCompile(`<code id="decode-command">([^<]+)</code>`).FindStringSubmatch(index)
	if match == nil {
		t.Fatal("website must provide a copyable decode example")
	}
	args := strings.Fields(match[1])
	if len(args) != 2 || args[0] != "jwtd" {
		t.Fatalf("decode example must be a runnable jwtd command, got %q", match[1])
	}
	parsed, err := parseUnverifiedJWT(args[1])
	if err != nil {
		t.Fatalf("website sample token must decode: %v", err)
	}
	if parsed.claims["sub"] != "demo-user" || parsed.claims["name"] != "jwtd example" {
		t.Errorf("sample must decode to its documented demo claims, got %v", parsed.claims)
	}
}

func TestWebsiteCopyContract(t *testing.T) {
	index := readWebsiteFile(t, "site", "index.html")
	normalizedIndex := normalizeMarkup(index)
	for label, required := range map[string]string{
		"page title":             `<title>jwtd - JWT, JWS, and JWE inspection</title>`,
		"meta description":       `<meta name="description" content="Decode JWTs, verify JWS signatures, and decrypt JWEs from the terminal.">`,
		"Open Graph title":       `<meta property="og:title" content="jwtd - JWT, JWS, and JWE inspection">`,
		"Open Graph summary":     `<meta property="og:description" content="Decode JWTs, verify JWS signatures, and decrypt JWEs from the terminal.">`,
		"hero eyebrow":           `<p class="eyebrow">A command-line tool for JWT, JWS, and JWE</p>`,
		"hero heading":           `<h1 id="hero-title">Read and verify tokens <span>on your own machine.</span></h1>`,
		"primary action":         `<a class="button" href="#install">Install jwtd</a>`,
		"secondary action":       `<a class="text-link" href="#usage">View usage</a>`,
		"overview heading":       `<h2 id="capabilities-title">Focused tools for token inspection.</h2>`,
		"install heading":        `<h2 id="install-title">Install jwtd.</h2>`,
		"usage heading":          `<h2 id="usage-title">Common workflows.</h2>`,
		"signature guidance":     `Verify the cryptographic signature without evaluating claims such as expiry. Invalid signatures exit nonzero.`,
		"decryption guidance":    `Compact JWEs are detected automatically. Provide a private key to decrypt the payload.`,
		"keys heading":           `<h2 id="key-formats-title">Use the key format you have.</h2>`,
		"security heading":       `<h2 id="release-security-title">Verifiable releases.</h2>`,
		"security guidance":      `Release archives and Linux packages are listed in <code>checksums.txt</code>, which is signed with a keyless Cosign bundle. Each archive also includes a Syft SPDX SBOM.`,
		"symmetric key guidance": `Pass the secret explicitly: <code>hmac:&lt;file&gt;</code> for a file of secret bytes, or <code>raw:&lt;secret&gt;</code> for an inline one.`,
		"ssh key guidance":       `OpenSSH public keys work directly`,
		"x5c capability":         `<h3>Inspect embedded certificates</h3>`,
		"x5c never trusted":      `The chain is only shown, never used to verify the token`,
		"ssh key capability":     `Load PEM, DER, certificates, JWKs, OpenSSH public keys, encoded keys, or raw secrets.`,
		"ssh key command":        `jwtd --key ~/.ssh/id_ed25519.pub`,
		"x5c json workflow":      `jq '.certificates[0]'`,
		"footer copy":            `<p>A focused CLI for JWT, JWS, and JWE inspection.</p>`,
		"json capability":        `<h3>Script with JSON</h3>`,
		"json workflow":          `<h3>Emit machine-readable JSON</h3>`,
		"color workflow":         `<h3>Control color output</h3>`,
		"kid key format":         `Single keys, or the set entry matching the token's kid`,
		"completions note":       `packages install shell completions for bash, zsh, and fish.`,
		"json faq":               `<summary><h3>Can I get machine-readable output?</h3></summary>`,
		"json claimsValid":       `<code>claimsValid</code> when claim validation is requested`,
		"expiry faq flag hint":   `Pass <code>--verify-claims</code>, or any of <code>--aud</code>,`,
		"hmac file example":      `jwtd --key hmac:/path/to/secret.key`,
		"bearer prefix note":     `Wrapped lines, surrounding quotes, and <code>Authorization: Bearer</code> prefixes are stripped automatically.`,
		"alg pinning workflow":   `jwtd --alg EdDSA --key /path/to/public-key.pem`,
		"extended claims":        `jwtd --at 2026-07-25T10:00:00Z --leeway 30s --sub user_2048 --require-exp`,
		"timezone workflow":      `jwtd --tz America/New_York`,
		"quiet workflow":         `jwtd -q --key /path/to/public-key.pem --verify-claims`,
		"jwks disambiguation":    `disambiguated by use and alg`,
		"claim extraction":       `jwtd --key /path/to/public-key.pem --claim sub`,
		"extraction withholding": `If a requested check fails, nothing is printed to stdout`,
		"verify key workflow":    `jwtd --key /path/to/private-key.pem --verify-key /path/to/issuer-public-key.pem`,
		"extraction capability":  `<h3>Extract a single value</h3>`,
		"nested claims usage":    `For a JWE, the claims checked are the innermost claims set`,
		"verify key env":         `<code>JWTD_VERIFY_KEY</code> does the same for <code>--verify-key</code>`,
		"encrypted id token faq": `<summary><h3>How do I check an encrypted OIDC ID token?</h3></summary>`,
		"single claim faq":       `<summary><h3>Can I print just one claim?</h3></summary>`,
		"external jwks workflow": `jwtd --key &lt;(curl -fsSL https://issuer.example/.well-known/jwks.json)`,
		"no key fetching faq":    `It never fetches keys either`,
		"diff capability":        `<h3>Compare two tokens</h3>`,
		"diff workflow":          `jwtd diff --key jwks.json "$OLD_TOKEN" "$NEW_TOKEN"`,
		"diff exit code":         `jwtd diff --exit-code "$OLD_TOKEN" "$NEW_TOKEN"`,
		"sd-jwt capability":      `<h3>Decode SD-JWTs</h3>`,
		"sd-jwt workflow":        `jwtd --key /path/to/issuer-public-key.pem --claim given_name "$SD_JWT"`,
		"sd-jwt faq":             `<summary><h3>How does jwtd check an SD-JWT?</h3></summary>`,
		"sd-jwt cnf trust":       `only after the issuer signature verified against the key you pass`,
		"json ser capability":    `<h3>Read JSON Serialization</h3>`,
		"json ser workflow":      `jwtd --key jwks.json &lt; general-jws.json`,
		"stream capability":      `<h3>Process token streams</h3>`,
		"stream workflow":        `cat tokens.txt | jwtd --stream --key /path/to/public-key.pem --claim sub`,
		"stream ndjson":          `cat tokens.txt | jwtd --stream --json | jq -c '.payload.sub'`,
	} {
		if !strings.Contains(normalizedIndex, normalizeMarkup(required)) {
			t.Errorf("site/index.html is missing refined %s %q", label, required)
		}
	}

	for _, retired := range []string{
		"Trust the evidence.",
		"the full token path",
		"Read the field guide",
		"Bring real keys",
		"Verify before execution",
		"people who live in terminals",
	} {
		if strings.Contains(index, retired) {
			t.Errorf("site/index.html must not retain dramatic phrase %q", retired)
		}
	}
}

// TestHeroInstallCommandAnatomy keeps the hero command presenting itself the
// same way as the ~20 .command-block instances below it: a label, then the
// command, then the copy row. The hero once put its copy button beside the
// command and its label underneath, which made it read as a different component
// than every other command on the page.
//
// It also keeps the hero's shell prompt out of the element the copy button
// reads: script.js copies the textContent of #hero-install-command, so a "$"
// inside it would land on the clipboard and fail when pasted.
func TestHeroInstallCommandAnatomy(t *testing.T) {
	index := readWebsiteFile(t, "site", "index.html")

	// Ordered by their unique identifiers rather than by parsing the subtree,
	// which is enough to catch the slots being rearranged.
	slots := []struct {
		name   string
		marker string
	}{
		{"method label", `id="hero-install-method"`},
		{"command", `id="hero-install-command"`},
		{"copy row", `data-copy-target="hero-install-command"`},
	}
	previous := -1
	for _, slot := range slots {
		at := strings.Index(index, slot.marker)
		if at < 0 {
			t.Fatalf("site/index.html is missing the hero %s (%s)", slot.name, slot.marker)
		}
		if at < previous {
			t.Errorf("hero %s is out of order: expected label, then command, then copy row, matching .command-block", slot.name)
		}
		previous = at
	}

	command := regexp.MustCompile(`(?s)<code id="hero-install-command">(.*?)</code>`).FindStringSubmatch(index)
	if command == nil {
		t.Fatal("site/index.html must define the hero install command as #hero-install-command")
	}
	if strings.ContainsAny(command[1], "$>") {
		t.Errorf("hero install command must not contain a shell prompt, got %q", command[1])
	}
	if strings.Contains(command[1], "\n") {
		t.Errorf("hero install command must stay on one line, got %q", command[1])
	}

	// The prompt is decorative, so it is hidden from assistive technology and
	// sits outside the copied element.
	if !strings.Contains(normalizeMarkup(index), normalizeMarkup(`<span class="hero-prompt" aria-hidden="true">$ </span><code id="hero-install-command">`)) {
		t.Error("the hero prompt must precede #hero-install-command as an aria-hidden span outside it")
	}
}

// TestOpenGraphCard holds the Open Graph card to the size index.html advertises
// and keeps its source out of the deployed directory. index.html hard-codes
// og:image:width/height, so a replacement image of a different size would make
// every social embed crop or letterbox the card while the markup still claimed
// the old dimensions.
func TestOpenGraphCard(t *testing.T) {
	const wantWidth, wantHeight = 1200, 630

	file, err := os.Open(filepath.Join("site", "og.png"))
	if err != nil {
		t.Fatalf("opening site/og.png: %v", err)
	}
	defer file.Close()

	config, format, err := image.DecodeConfig(file)
	if err != nil {
		t.Fatalf("decoding site/og.png: %v", err)
	}
	if format != "png" {
		t.Errorf("site/og.png must be a PNG, got %s", format)
	}
	if config.Width != wantWidth || config.Height != wantHeight {
		t.Errorf("site/og.png must be %dx%d, got %dx%d", wantWidth, wantHeight, config.Width, config.Height)
	}

	index := readWebsiteFile(t, "site", "index.html")
	normalizedIndex := normalizeMarkup(index)
	for property, value := range map[string]int{"og:image:width": wantWidth, "og:image:height": wantHeight} {
		meta := fmt.Sprintf(`<meta property=%q content="%d">`, property, value)
		if !strings.Contains(normalizedIndex, normalizeMarkup(meta)) {
			t.Errorf("site/index.html must declare %s as %d to match site/og.png", property, value)
		}
	}

	// The Pages artifact is the site/ directory, so the generator living there
	// would publish it as a page of its own.
	source := readWebsiteFile(t, "og", "og.html")
	if !strings.Contains(source, "site/og.png") {
		t.Error("og/og.html must document that it renders to site/og.png")
	}
	if _, err := os.Stat(filepath.Join("site", "og.html")); err == nil {
		t.Error("the Open Graph card source must stay outside site/, which is deployed verbatim")
	}
}

func TestLinuxPackageHeaderLayout(t *testing.T) {
	styles := readWebsiteFile(t, "site", "styles.css")
	for selector, declarations := range map[string][]string{
		".linux-commands .command-block > p": {
			"display: flex",
			"align-items: flex-start",
			"justify-content: space-between",
			"gap: 1rem",
		},
		".package-link": {
			"float: none",
			"flex: 0 0 auto",
			"white-space: nowrap",
		},
	} {
		rule := regexp.MustCompile(`(?s)` + regexp.QuoteMeta(selector) + `\s*\{([^}]*)\}`).FindStringSubmatch(styles)
		if rule == nil {
			t.Errorf("site/styles.css is missing %s rule", selector)
			continue
		}
		for _, declaration := range declarations {
			if !strings.Contains(rule[1], declaration) {
				t.Errorf("site/styles.css %s rule is missing %q", selector, declaration)
			}
		}
	}
}

type pagesWorkflowContract struct {
	On struct {
		WorkflowRun struct {
			Workflows []string `yaml:"workflows"`
			Types     []string `yaml:"types"`
			Branches  []string `yaml:"branches"`
		} `yaml:"workflow_run"`
	} `yaml:"on"`
	Permissions map[string]string `yaml:"permissions"`
	Concurrency struct {
		Group            string `yaml:"group"`
		CancelInProgress bool   `yaml:"cancel-in-progress"`
	} `yaml:"concurrency"`
	Jobs map[string]struct {
		If          string            `yaml:"if"`
		Needs       string            `yaml:"needs"`
		Permissions map[string]string `yaml:"permissions"`
		Environment struct {
			Name string `yaml:"name"`
			URL  string `yaml:"url"`
		} `yaml:"environment"`
		Steps []struct {
			ID   string         `yaml:"id"`
			Uses string         `yaml:"uses"`
			Run  string         `yaml:"run"`
			With map[string]any `yaml:"with"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

func TestWebsitePagesWorkflowContract(t *testing.T) {
	data := readWebsiteFile(t, ".github", "workflows", "pages.yml")
	var workflow pagesWorkflowContract
	if err := yaml.Unmarshal([]byte(data), &workflow); err != nil {
		t.Fatalf("parsing Pages workflow: %v", err)
	}

	if want := map[string]string{"contents": "read", "pages": "read"}; !maps.Equal(workflow.Permissions, want) {
		t.Errorf("root Pages permissions must be exactly %v, got %v", want, workflow.Permissions)
	}
	if workflow.Concurrency.Group != "pages" || !workflow.Concurrency.CancelInProgress {
		t.Errorf("Pages concurrency must cancel superseded deployments, got %+v", workflow.Concurrency)
	}

	build, ok := workflow.Jobs["build"]
	if !ok {
		t.Fatal("Pages workflow must define a build job")
	}
	trigger := workflow.On.WorkflowRun
	if !slices.Equal(trigger.Workflows, []string{"release"}) ||
		!slices.Equal(trigger.Types, []string{"completed"}) ||
		!slices.Equal(trigger.Branches, []string{"main"}) {
		t.Errorf("Pages must refresh after the release workflow completes on main, got %+v", trigger)
	}
	if build.If != "github.event_name != 'workflow_run' || github.event.workflow_run.conclusion == 'success'" {
		t.Errorf("Pages must preserve push/manual builds and skip unsuccessful releases, got %q", build.If)
	}
	deploy, ok := workflow.Jobs["deploy"]
	if !ok {
		t.Fatal("Pages workflow must define a deploy job")
	}
	if deploy.Needs != "build" {
		t.Errorf("deploy job must need build, got %q", deploy.Needs)
	}
	if want := map[string]string{"pages": "write", "id-token": "write"}; !maps.Equal(deploy.Permissions, want) {
		t.Errorf("deploy permissions must be exactly %v, got %v", want, deploy.Permissions)
	}
	if deploy.Environment.Name != "github-pages" || deploy.Environment.URL != "${{ steps.deployment.outputs.page_url }}" {
		t.Errorf("deploy environment must expose the official Pages URL, got %+v", deploy.Environment)
	}

	wantActions := map[string]string{
		"actions/checkout":              "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
		"actions/configure-pages":       "actions/configure-pages@45bfe0192ca1faeb007ade9deae92b16b8254a0d",
		"actions/upload-pages-artifact": "actions/upload-pages-artifact@fc324d3547104276b827a68afc52ff2a11cc49c9",
		"actions/deploy-pages":          "actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346",
	}
	seen := make(map[string]string)
	shaPinned := regexp.MustCompile(`^[^@]+@[0-9a-f]{40}$`)
	for _, job := range workflow.Jobs {
		for _, step := range job.Steps {
			if step.Uses == "" {
				continue
			}
			if !shaPinned.MatchString(step.Uses) {
				t.Errorf("Pages action must use a full SHA: %q", step.Uses)
			}
			name := strings.SplitN(step.Uses, "@", 2)[0]
			seen[name] = step.Uses
		}
	}
	if !maps.Equal(seen, wantActions) {
		t.Errorf("Pages actions must be exactly pinned official actions %v, got %v", wantActions, seen)
	}

	var artifactPath string
	for _, step := range build.Steps {
		if strings.HasPrefix(step.Uses, "actions/upload-pages-artifact@") {
			artifactPath = fmt.Sprint(step.With["path"])
		}
	}
	if artifactPath != "site" {
		t.Errorf("Pages artifact path must be site, got %q", artifactPath)
	}

	var bakeScript string
	for _, step := range build.Steps {
		bakeScript += step.Run
	}
	if !strings.Contains(bakeScript, "gh release view") || !strings.Contains(bakeScript, "__VERSION__") {
		t.Errorf("Pages build job must bake the latest release version into the site, got %q", bakeScript)
	}
	if !strings.Contains(bakeScript, "git log -1 --format=%cs") || !strings.Contains(bakeScript, "__LASTMOD__") {
		t.Errorf("Pages build job must bake the deployed commit date into the sitemap, got %q", bakeScript)
	}
	if sitemap := readWebsiteFile(t, "site", "sitemap.xml"); !strings.Contains(sitemap, "<lastmod>__LASTMOD__</lastmod>") {
		t.Error("site/sitemap.xml must carry the __LASTMOD__ placeholder the Pages build fills in")
	}

	var deploymentID string
	for _, step := range deploy.Steps {
		if strings.HasPrefix(step.Uses, "actions/deploy-pages@") {
			deploymentID = step.ID
		}
	}
	if deploymentID != "deployment" {
		t.Errorf("deploy-pages step id must be deployment, got %q", deploymentID)
	}
}

func TestWebsiteToolingContract(t *testing.T) {
	testWorkflow := readWebsiteFile(t, ".github", "workflows", "test.yml")
	for label, required := range map[string]string{
		"pinned Node setup":       "actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1",
		"Node version":            "node-version: 26.13.1",
		"JavaScript syntax check": "node --check site/script.js",
		"JavaScript unit tests":   "node --test script.test.js",
	} {
		if !strings.Contains(testWorkflow, required) {
			t.Errorf("test workflow is missing %s marker %q", label, required)
		}
	}

	shaPinned := regexp.MustCompile(`uses:\s+[^\s@]+@[0-9a-f]{40}(?:\s|$)`)
	usesLine := regexp.MustCompile(`(?m)^\s*- uses:\s+\S+`)
	for _, line := range usesLine.FindAllString(testWorkflow, -1) {
		if !shaPinned.MatchString(line) {
			t.Errorf("test workflow action must preserve full-SHA pinning: %q", strings.TrimSpace(line))
		}
	}
}
