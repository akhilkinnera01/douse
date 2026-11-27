package policy

import (
	"strings"
	"unicode/utf8"
)

// popularPackages contains ~240 widely used npm packages (including scoped AI,
// MCP, TypeScript, and framework packages) used for brand-new slopsquatting checks.
var popularPackages = []string{
	"@anthropic-ai/sdk",
	"@aws-sdk/client-s3",
	"@aws-sdk/client-sts",
	"@babel/core",
	"@babel/preset-env",
	"@babel/preset-react",
	"@babel/preset-typescript",
	"@eslint/js",
	"@google/genai",
	"@grpc/grpc-js",
	"@hono/node-server",
	"@modelcontextprotocol/sdk",
	"@nestjs/common",
	"@nestjs/core",
	"@octokit/rest",
	"@openai/agents",
	"@playwright/test",
	"@prisma/client",
	"@radix-ui/react-dialog",
	"@reduxjs/toolkit",
	"@sentry/node",
	"@swc/core",
	"@tanstack/react-query",
	"@trpc/client",
	"@trpc/server",
	"@types/express",
	"@types/jest",
	"@types/lodash",
	"@types/node",
	"@types/react",
	"@types/react-dom",
	"@typescript-eslint/eslint-plugin",
	"@typescript-eslint/parser",
	"@vitejs/plugin-react",
	"acorn",
	"adm-zip",
	"ajv",
	"amqplib",
	"ansi-styles",
	"archiver",
	"arg",
	"argon2",
	"async",
	"autoprefixer",
	"aws-sdk",
	"axios",
	"babel-loader",
	"bcrypt",
	"bcryptjs",
	"better-sqlite3",
	"bluebird",
	"body-parser",
	"boxen",
	"bullmq",
	"cac",
	"chai",
	"chalk",
	"cheerio",
	"chokidar",
	"class-variance-authority",
	"classnames",
	"cli-progress",
	"clsx",
	"co",
	"colors",
	"commander",
	"compression",
	"concurrently",
	"consola",
	"cookie-parser",
	"core-js",
	"cors",
	"cross-env",
	"cross-spawn",
	"crypto-js",
	"css-loader",
	"csv-parse",
	"d3",
	"date-fns",
	"dayjs",
	"debug",
	"decimal.js",
	"deepmerge",
	"del",
	"dotenv",
	"dotenv-expand",
	"drizzle-orm",
	"ejs",
	"enquirer",
	"esbuild",
	"eslint",
	"eslint-config-prettier",
	"eslint-plugin-react",
	"eventemitter3",
	"execa",
	"express",
	"express-rate-limit",
	"fast-glob",
	"fast-json-stringify",
	"fastify",
	"figlet",
	"file-type",
	"form-data",
	"formidable",
	"framer-motion",
	"fs-extra",
	"glob",
	"globby",
	"got",
	"graceful-fs",
	"graphql",
	"handlebars",
	"helmet",
	"highlight.js",
	"hono",
	"http-errors",
	"http-proxy",
	"http-proxy-middleware",
	"husky",
	"i18next",
	"iconv-lite",
	"immer",
	"inquirer",
	"invariant",
	"ioredis",
	"ip",
	"is-ci",
	"isomorphic-fetch",
	"jest",
	"jimp",
	"joi",
	"jose",
	"js-cookie",
	"js-yaml",
	"jsdom",
	"json5",
	"jsonwebtoken",
	"jszip",
	"kafkajs",
	"katex",
	"klaw",
	"kleur",
	"knex",
	"koa",
	"langchain",
	"less",
	"lint-staged",
	"listr2",
	"lodash",
	"lodash-es",
	"log4js",
	"lru-cache",
	"lucide-react",
	"luxon",
	"magic-string",
	"marked",
	"markdown-it",
	"meow",
	"mime-types",
	"minimatch",
	"minimist",
	"mkdirp",
	"mocha",
	"moment",
	"mongoose",
	"morgan",
	"ms",
	"multer",
	"mustache",
	"mysql2",
	"nanoid",
	"next",
	"node-cron",
	"node-fetch",
	"nodemailer",
	"nodemon",
	"nunjucks",
	"nuxt",
	"nx",
	"object-hash",
	"openai",
	"open",
	"ora",
	"p-limit",
	"p-queue",
	"p-retry",
	"papaparse",
	"parcel",
	"passport",
	"path-to-regexp",
	"pdfkit",
	"pg",
	"picocolors",
	"picomatch",
	"pino",
	"playwright",
	"postcss",
	"prettier",
	"prisma",
	"prismjs",
	"prompts",
	"protobufjs",
	"pug",
	"puppeteer",
	"qs",
	"ramda",
	"react",
	"react-dom",
	"react-hook-form",
	"react-router-dom",
	"recharts",
	"redis",
	"redux",
	"reflect-metadata",
	"remark",
	"request",
	"resolve",
	"rimraf",
	"rollup",
	"rxjs",
	"sass",
	"semver",
	"send",
	"serve-static",
	"sharp",
	"shelljs",
	"sinon",
	"slash",
	"socket.io",
	"socket.io-client",
	"sqlite3",
	"strip-ansi",
	"styled-components",
	"superagent",
	"supertest",
	"svelte",
	"swagger-ui-express",
	"tailwind-merge",
	"tailwindcss",
	"tar",
	"three",
	"tiny-invariant",
	"toml",
	"tough-cookie",
	"ts-jest",
	"ts-node",
	"tslib",
	"tsx",
	"turbo",
	"type-fest",
	"typescript",
	"underscore",
	"undici",
	"unzipper",
	"url-join",
	"uuid",
	"validator",
	"vite",
	"vitest",
	"vue",
	"webpack",
	"which",
	"winston",
	"ws",
	"xlsx",
	"xml2js",
	"yaml",
	"yargs",
	"yup",
	"zod",
	"zustand",
}

var popularSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(popularPackages))
	for _, p := range popularPackages {
		m[p] = struct{}{}
	}
	return m
}()

// CheckSlopsquat returns the closest popular npm package name within maxDist
// Levenshtein edits if pkg is not itself an exact popular package match.
// Very short packages or targets (<= 3 runes) require edit distance <= 1 to
// avoid spurious matches against 2-letter package names such as "pg" or "ws".
func CheckSlopsquat(pkg string, maxDist int) (string, int) {
	if maxDist <= 0 {
		return "", 0
	}
	norm := strings.ToLower(strings.TrimSpace(pkg))
	if norm == "" {
		return "", 0
	}
	if _, exact := popularSet[norm]; exact {
		return "", 0
	}

	pkgRunes := utf8.RuneCountInString(norm)
	bestMatch := ""
	bestDist := maxDist + 1

	for _, candidate := range popularPackages {
		limit := maxDist
		if pkgRunes <= 3 || utf8.RuneCountInString(candidate) <= 3 {
			if limit > 1 {
				limit = 1
			}
		}

		d := Levenshtein(norm, candidate)
		if d == 0 || d > limit {
			continue
		}
		if d < bestDist || (d == bestDist && (bestMatch == "" || candidate < bestMatch)) {
			bestDist = d
			bestMatch = candidate
		}
	}

	if bestMatch == "" {
		return "", 0
	}
	return bestMatch, bestDist
}

// Levenshtein computes the rune-level Levenshtein edit distance between a and b.
func Levenshtein(a, b string) int {
	ra := []rune(a)
	rb := []rune(b)

	if len(ra) < len(rb) {
		ra, rb = rb, ra
	}
	if len(rb) == 0 {
		return len(ra)
	}

	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}

	for i, ca := range ra {
		curr[0] = i + 1
		for j, cb := range rb {
			cost := 1
			if ca == cb {
				cost = 0
			}
			del := prev[j+1] + 1
			ins := curr[j] + 1
			sub := prev[j] + cost

			best := del
			if ins < best {
				best = ins
			}
			if sub < best {
				best = sub
			}
			curr[j+1] = best
		}
		prev, curr = curr, prev
	}

	return prev[len(rb)]
}
