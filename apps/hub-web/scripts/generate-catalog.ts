import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  base64UrlToBytes,
  sha256Prefixed,
  verifyNodeManifest,
  verifyWorkflowPack,
} from '@bot-hub/protocol';
import {
  buildDetailPath,
  formatEd25519KeyFingerprint,
  type CatalogWorkflowItem,
  type GeneratedCatalog,
} from '../src/catalog';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const appRoot = path.resolve(scriptDir, '..');
const repoRoot = path.resolve(appRoot, '../..');
const registryDir = path.join(repoRoot, 'registry');
const nodesDir = path.join(registryDir, 'nodes');
const snapshotsDir = path.join(registryDir, 'snapshots');
const generatedDir = path.join(appRoot, 'src/generated');

async function computePublicKeyFingerprint(publicKey: string): Promise<string> {
  const keySha256 = await sha256Prefixed(base64UrlToBytes(publicKey));
  return formatEd25519KeyFingerprint(publicKey, keySha256);
}

async function main(): Promise<void> {
  const items: CatalogWorkflowItem[] = [];
  let nodeCount = 0;

  if (fs.existsSync(nodesDir)) {
    const nodeFiles = fs
      .readdirSync(nodesDir)
      .filter((f) => f.endsWith('.json'))
      .sort();

    for (const file of nodeFiles) {
      const rawJson: unknown = JSON.parse(fs.readFileSync(path.join(nodesDir, file), 'utf8'));
      const manifestCheck = await verifyNodeManifest(rawJson);
      if (!manifestCheck.ok) {
        throw new Error(
          `Invalid manifest in registry/nodes/${file}: ${manifestCheck.issues.map((i) => i.code).join(', ')}`,
        );
      }

      const manifest = manifestCheck.manifest;
      const host = new URL(manifest.origin).host;
      const publicKeyFingerprint = await computePublicKeyFingerprint(manifest.identity.publicKey);
      nodeCount += 1;

      for (const wf of manifest.workflows) {
        const hashHex = wf.canonicalSha256.replace(/^sha256:/, '');
        const snapRel = path.join(host, `${wf.id}@${hashHex}.md`);
        const snapFull = path.join(snapshotsDir, snapRel);
        if (!fs.existsSync(snapFull)) {
          throw new Error(`Missing verified snapshot for ${host}/${wf.id}: ${snapRel}`);
        }
        const rawBytes = fs.readFileSync(snapFull);
        const packCheck = await verifyWorkflowPack(rawBytes);
        if (!packCheck.ok) {
          throw new Error(
            `Snapshot failed protocol verification (${snapRel}): ${packCheck.issues.map((i) => i.code).join(', ')}`,
          );
        }
        if (packCheck.canonicalSha256 !== wf.canonicalSha256) {
          throw new Error(`Snapshot SHA-256 mismatch for ${snapRel}`);
        }

        const fm = packCheck.frontmatter;
        const outputs = fm.ioContract.outputs.map((out) => ({
          name: out.name,
          path: out.path,
          format: out.format,
          schemaHint: out.schemaHint,
          pipeCompatibleWith: out.pipeCompatibleWith ?? [],
        }));
        const pipeCompatibleWith = Array.from(
          new Set(outputs.flatMap((out) => out.pipeCompatibleWith)),
        );

        items.push({
          origin: manifest.origin,
          host,
          authorName: manifest.author.name,
          authorHomepage: manifest.author.homepage,
          keyId: manifest.identity.keyId,
          publicKey: manifest.identity.publicKey,
          publicKeyFingerprint,
          id: wf.id,
          version: wf.version,
          title: wf.title,
          scenario: fm.scenario,
          summary: fm.summary,
          minModelTier: fm.minModelTier,
          cleanSessionRequired: fm.cleanSessionRequired,
          fsMode: fm.capabilities.fsMode,
          readGlobs: fm.capabilities.readGlobs,
          writeDir: fm.capabilities.writeDir,
          network: fm.capabilities.network,
          allowedDomains: fm.capabilities.allowedDomains,
          shell: fm.capabilities.shell,
          immutableInputs: fm.ioContract.immutableInputs,
          onMissingInput: fm.ioContract.onMissingInput,
          inputs: fm.ioContract.inputs.map((inp) => ({
            name: inp.name,
            path: inp.path,
            format: inp.format,
            required: inp.required,
            minFiles: inp.minFiles,
            description: inp.description,
          })),
          outputs,
          pipeCompatibleWith,
          pageUrl: wf.pageUrl,
          rawUrl: wf.rawUrl,
          detailPath: buildDetailPath(host, wf.id),
          snapshotPath: `/snapshots/${host}/${wf.id}@${hashHex}.md`,
          canonicalSha256: wf.canonicalSha256,
          updatedAt: wf.updatedAt,
          rawMarkdown: packCheck.canonical,
        });
      }
    }
  }

  fs.mkdirSync(generatedDir, { recursive: true });
  const catalog: GeneratedCatalog = {
    generatedAt: new Date().toISOString(),
    nodeCount,
    workflowCount: items.length,
    items,
  };
  fs.writeFileSync(
    path.join(generatedDir, 'catalog.json'),
    `${JSON.stringify(catalog, null, 2)}\n`,
    'utf8',
  );
  console.log(`generated catalog.json: ${nodeCount} nodes, ${items.length} workflows`);
}

main().catch((error: unknown) => {
  console.error(error);
  process.exit(1);
});
