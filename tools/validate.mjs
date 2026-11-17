#!/usr/bin/env node
// Node.js 標準モジュールのみ。既定の入力はこのファイルから ../questions.js。
// 例: node tools/validate.mjs [別のquestions.js] [--all]
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import vm from 'node:vm';

const EXAMS = {
  saa: {
    name: 'SAA', domains: 4, pattern: /^d([1-4])-\d{2,3}$/,
    topics: ['IAM / Organizations / KMS・暗号化 / シークレット管理 / Cognito / WAF・Shield / 脅威検出・監査 / VPC / VPC エンドポイント / ハイブリッド接続 / EC2 / Auto Scaling / ELB / コンテナ / Lambda・サーバーレス / API Gateway / S3 / EBS / EFS・FSx / ストレージ移行 / RDS・Aurora / DynamoDB / ElastiCache / CloudFront / Route 53 / Global Accelerator / SQS・SNS / EventBridge・Step Functions / Kinesis / 分析 / 監視・ログ / バックアップ・DR / 購入オプション / コスト管理 / データ転送料金'],
  },
  clf: {
    name: 'CLF', domains: 4, pattern: /^clf-d([1-4])-\d{2,3}$/,
    topics: [
      'クラウドの利点 / 設計原則 / 移行 / クラウドの経済性',
      '責任共有モデル / ガバナンス・コンプライアンス / アクセス管理 / セキュリティサービス',
      'デプロイと運用 / グローバルインフラ / コンピューティング / データベース / ネットワーク / ストレージ / AI/ML・分析 / その他のサービス',
      '料金モデル / 請求・コスト管理 / サポート・技術リソース',
    ],
  },
  sap: {
    name: 'SAP', domains: 5, pattern: /^sap-d([1-5])-\d{2,3}$/,
    topics: [
      'アプリケーション設計 / AI/ML の統合 / ハイブリッド接続 / ネットワーク設計 / データとストレージの設計',
      'ID とアクセス / 暗号化と鍵管理 / マルチアカウント統制 / コンプライアンス / セキュリティ対策',
      '購入オプション / コスト管理 / データ転送コスト / ストレージと DB のコスト',
      '移行 / 災害対策 / 事業継続',
      'IaC / CI/CD / 可観測性 / 運用の自動化',
    ],
  },
};
const NODE_KINDS = new Set('client onprem compute container serverless storage database network security integration analytics management'.split(' '));
const GROUP_KINDS = new Set('region az vpc subnet-public subnet-private account onprem generic'.split(' '));
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const text = value => typeof value === 'string';
const chars = value => [...value].length;
// 半角 ASCII・半角カナは 1、それ以外は 2。改行等も幅に含める。
const width = value => [...value].reduce((sum, ch) => sum + (/^[\u0000-\u007f\uff61-\uff9f]$/.test(ch) ? 1 : 2), 0);
const integerIn = (value, min, max) => Number.isInteger(value) && value >= min && value <= max;
const percent = (n, total) => total ? `${(100 * n / total).toFixed(1)}%` : '対象なし';

function report(name) {
  const errors = [], warnings = [];
  return { name, errors, warnings,
    error: (kind, id, message) => errors.push({ kind, id, message }),
    warn: (kind, id, message) => warnings.push({ kind, id, message }),
  };
}

// 線分と開いた長方形の slab 判定。辺や角に触れるだけなら「横切る」に含めない。
function crossesBox(a, b, node) {
  const center = n => [n.c * 200 + 100, n.r * 120 + 60];
  const start = center(a), end = center(b), box = center(node);
  let lo = 0, hi = 1;
  for (let axis = 0; axis < 2; axis++) {
    const half = axis === 0 ? 60 : 24;
    const min = box[axis] - half, max = box[axis] + half;
    const delta = end[axis] - start[axis];
    if (delta === 0) {
      if (start[axis] <= min || start[axis] >= max) return false;
    } else {
      const t1 = (min - start[axis]) / delta, t2 = (max - start[axis]) / delta;
      lo = Math.max(lo, Math.min(t1, t2));
      hi = Math.min(hi, Math.max(t1, t2));
      if (hi <= lo) return false;
    }
  }
  return hi > lo;
}

function validateDiagram(d, id, out) {
  const error = (kind, message) => out.error(kind, id, message);
  if (!object(d)) { error('構成図の型', 'diagram はオブジェクトまたは null が必要'); return; }
  const gridOK = integerIn(d.cols, 1, 6) && integerIn(d.rows, 1, 4);
  if (!gridOK) error('構成図のサイズ', 'cols は整数 1〜6、rows は整数 1〜4 が必要');
  const checkWidth = (value, limit, label, optional = false) => {
    if (optional && value === undefined) return;
    if (!text(value)) error('構成図の文字列', `${label} は文字列が必要`);
    else if (width(value) > limit) error('構成図の表示幅', `${label} の表示幅 ${width(value)} > ${limit}`);
  };
  checkWidth(d.caption, 70, 'caption');
  if (text(d.caption) && !d.caption.startsWith('正解の構成: ')) out.warn('caption の接頭辞', id, 'caption が「正解の構成: 」で始まっていない');
  for (const key of ['nodes', 'edges']) {
    if (!Array.isArray(d[key])) error('構成図の配列', `${key} は配列が必要`);
  }
  // groups は枠が不要なら省略可。sub・edge label・style も省略可。
  if (d.groups !== undefined && !Array.isArray(d.groups)) error('構成図の配列', 'groups は配列が必要');
  const nodes = Array.isArray(d.nodes) ? d.nodes : [];
  const edges = Array.isArray(d.edges) ? d.edges : [];
  const groups = Array.isArray(d.groups) ? d.groups : [];
  const byId = new Map(), positions = new Set(), validNodes = [];
  nodes.forEach((n, i) => {
    const label = `nodes[${i}]`;
    if (!object(n)) { error('ノードの型', `${label} はオブジェクトが必要`); return; }
    if (!text(n.id) || !n.id) error('ノード id', `${label}.id は空でない文字列が必要`);
    else if (byId.has(n.id)) error('ノード id 重複', `ノード id「${n.id}」が重複`);
    else byId.set(n.id, n);
    if (!NODE_KINDS.has(n.kind)) error('ノード kind', `${label}.kind「${n.kind}」は未定義`);
    checkWidth(n.label, 16, `${label}.label`);
    checkWidth(n.sub, 20, `${label}.sub`, true);
    if (!gridOK || !integerIn(n.c, 0, d.cols - 1) || !integerIn(n.r, 0, d.rows - 1)) {
      error('ノード位置', `${label} (${n.c}, ${n.r}) が整数のマス範囲外`);
    } else {
      const pos = `${n.c},${n.r}`;
      if (positions.has(pos)) error('ノード位置重複', `マス (${pos}) に複数のノード`);
      positions.add(pos);
      validNodes.push(n);
    }
  });
  const validGroups = [];
  groups.forEach((g, i) => {
    const label = `groups[${i}]`;
    if (!object(g)) { error('枠の型', `${label} はオブジェクトが必要`); return; }
    if (!GROUP_KINDS.has(g.kind)) error('枠 kind', `${label}.kind「${g.kind}」は未定義`);
    if (!text(g.label)) error('構成図の文字列', `${label}.label は文字列が必要`);
    if (!gridOK || !integerIn(g.c, 0, d.cols - 1) || !integerIn(g.r, 0, d.rows - 1) ||
        !integerIn(g.w, 1, d.cols) || !integerIn(g.h, 1, d.rows) || g.c + g.w > d.cols || g.r + g.h > d.rows) {
      error('枠の範囲', `${label} の c/r/w/h が整数のマス範囲外`);
    } else validGroups.push({ ...g, index: i });
  });
  const contains = (a, b) => a.c <= b.c && a.r <= b.r && a.c + a.w >= b.c + b.w && a.r + a.h >= b.r + b.h;
  const equal = (a, b) => ['c', 'r', 'w', 'h'].every(key => a[key] === b[key]);
  const overlaps = (a, b) => a.c < b.c + b.w && b.c < a.c + a.w && a.r < b.r + b.h && b.r < a.r + a.h;
  for (let i = 0; i < validGroups.length; i++) {
    const a = validGroups[i];
    for (const b of validGroups.slice(i + 1)) {
      if (overlaps(a, b) && !contains(a, b) && !contains(b, a)) error('枠の部分的重なり', `groups[${a.index}] と groups[${b.index}] が部分的に重なる`);
      if (contains(b, a) && !equal(a, b)) error('枠の並び順', `外側の groups[${b.index}] を groups[${a.index}] より先に並べる必要がある`);
    }
    // 同じ範囲の枠は配列順に外→内とみなす（VPC とサブネット等）。
    const depth = 1 + validGroups.filter(b => b !== a && contains(b, a) && (!equal(a, b) || b.index < a.index)).length;
    if (depth > 3) error('枠の入れ子', `groups[${a.index}] の入れ子が ${depth} 段（上限 3）`);
  }
  const validSet = new Set(validNodes);
  edges.forEach((edge, i) => {
    const label = `edges[${i}]`;
    if (!object(edge)) { error('矢印の型', `${label} はオブジェクトが必要`); return; }
    const a = byId.get(edge.from), b = byId.get(edge.to);
    if (!a || !b) error('矢印の参照先', `${label} (${edge.from} → ${edge.to}) の参照先がない`);
    if (edge.style !== undefined && !['solid', 'dashed'].includes(edge.style)) error('矢印 style', `${label}.style は solid/dashed または省略が必要`);
    if (edge.both !== undefined && typeof edge.both !== 'boolean') error('矢印 both', `${label}.both は真偽値が必要`);
    checkWidth(edge.label, 14, `${label}.label`, true);
    if (!validSet.has(a) || !validSet.has(b)) return;
    for (const n of validNodes) {
      if (n !== a && n !== b && crossesBox(a, b, n)) error('矢印の箱横断', `${label} (${edge.from} → ${edge.to}) が箱「${n.id}」を横切る`);
    }
  });
}

function validateExam(key, questions, out) {
  const config = EXAMS[key], seen = new Set();
  const topics = new Map(config.topics.flatMap((group, i) => group.split(' / ').map(t => [t, i + 1])));
  const stats = { single: 0, multi: 0, longest: 0, eligible: 0, singlePos: [0, 0, 0, 0], multiPos: [0, 0, 0, 0, 0] };
  if (!Array.isArray(questions)) { out.error('試験データ', key, '問題一覧は配列が必要'); return stats; }
  if (!questions.length) out.error('試験データ', key, '問題一覧が空');
  questions.forEach((q, index) => {
    const id = object(q) && text(q.id) ? q.id : `${key} の ${index + 1} 問目`;
    const error = (kind, message) => out.error(kind, id, message);
    const warn = (kind, message) => out.warn(kind, id, message);
    if (!object(q)) { error('問題の型', '問題はオブジェクトが必要'); return; }
    const match = text(q.id) && config.pattern.exec(q.id);
    if (!match) error('id 形式', 'id の試験接頭辞・分野番号・2〜3 桁の連番が不正');
    if (seen.has(q.id)) error('id 重複', 'id が同じ試験内で重複');
    seen.add(q.id);
    if (!integerIn(q.domain, 1, config.domains)) error('domain 範囲', `domain は整数 1〜${config.domains} が必要`);
    if (match && Number(match[1]) !== q.domain) error('id と domain', `id の分野 ${match[1]} と domain ${q.domain} が不一致`);
    if (!topics.has(q.topic)) error('topic 一覧', `topic「${q.topic}」が ${config.name} の一覧にない`);
    else if (key !== 'saa' && topics.get(q.topic) !== q.domain) warn('topic の分野', `topic「${q.topic}」の分野 ${topics.get(q.topic)} と domain ${q.domain} が不一致`);
    if (!['single', 'multi'].includes(q.type)) error('問題 type', 'type は single または multi が必要');
    else stats[q.type]++;
    for (const field of ['stem', 'explain', 'point']) {
      if (!text(q[field]) || !q[field].trim()) error('必須文字列', `${field} は空でない文字列が必要`);
    }
    if (text(q.stem) && q.stem.includes('（2 つ選択してください。）')) warn('stem の選択指示', 'stem に画面側が付ける「（2 つ選択してください。）」が入っている');
    if (text(q.point) && chars(q.point) > 120) warn('point 文字数', `point が ${chars(q.point)} 字（上限 120 字）`);
    const choices = Array.isArray(q.choices) ? q.choices : [];
    const answers = Array.isArray(q.answer) ? q.answer : [];
    const why = Array.isArray(q.why) ? q.why : [];
    for (const field of ['choices', 'answer', 'why']) if (!Array.isArray(q[field])) error('必須配列', `${field} は配列が必要`);
    // SAP は本番と同じく「6 択・正解 3 つ」の multi も認める（元データの意図。2026-11-17 決定）。
    const expected = q.type === 'single' ? [4, 1] : q.type === 'multi' ? (key === 'sap' && choices.length === 6 ? [6, 3] : [5, 2]) : null;
    if (expected && choices.length !== expected[0]) error('選択肢数', `${q.type} は ${expected[0]} 択が必要（実際 ${choices.length}）`);
    if (expected && answers.length !== expected[1]) error('正解数', `${q.type} は正解 ${expected[1]} 個が必要（実際 ${answers.length}）`);
    if (new Set(answers).size !== answers.length) error('answer 重複', 'answer に重複した番号がある');
    for (const a of answers) if (!integerIn(a, 0, choices.length - 1)) error('answer 範囲', `answer の値「${a}」が 0 始まりの選択肢範囲外`);
    const wording = new Set();
    choices.forEach((choice, i) => {
      if (!text(choice) || !choice.trim()) { error('選択肢の型', `choices[${i}] は空でない文字列が必要`); return; }
      // 前後の空白だけ除去し、表記ゆれや意味の同一性は推測しない。
      if (wording.has(choice.trim())) error('選択肢の重複', `choices[${i}] と同じ文言の選択肢がある`);
      wording.add(choice.trim());
    });
    if (why.length !== choices.length) error('why の数', `why ${why.length} 個と choices ${choices.length} 個が不一致`);
    why.forEach((reason, i) => {
      if (!text(reason) || !reason.trim()) error('理由の型', `why[${i}] は空でない文字列が必要`);
      else if (/^(正解。|不正解。)/u.test(reason.trimStart())) warn('why の接頭辞', `why[${i}] が「正解。」「不正解。」で始まっている`);
    });
    if (!Object.hasOwn(q, 'diagram')) error('diagram キー', 'diagram キーがない（構成図が不要なら null を指定）');
    else if (q.diagram !== null) validateDiagram(q.diagram, id, out);
    const validAnswer = expected && choices.length === expected[0] && answers.length === expected[1] &&
      new Set(answers).size === answers.length && answers.every(a => integerIn(a, 0, choices.length - 1));
    // 書式エラーのある問題も元データの位置集計に含める。重複番号は一度だけ数える。
    if (expected) {
      const positions = q.type === 'single' ? stats.singlePos : stats.multiPos;
      for (const a of new Set(answers)) {
        if (!integerIn(a, 0, choices.length - 1)) continue;
        while (positions.length <= a) positions.push(0);
        positions[a]++;
      }
      if (validAnswer && q.type === 'single' && choices.every(text)) {
        stats.eligible++;
        const lengths = choices.map(chars), a = answers[0];
        if (lengths.every((len, i) => i === a || len < lengths[a])) stats.longest++;
      }
    }
  });
  const ratio = stats.multi / questions.length;
  if (questions.length && (ratio < 0.15 || ratio > 0.20)) out.warn('multi の割合', '集計', `multi ${stats.multi}/${questions.length} 問 = ${percent(stats.multi, questions.length)}（目安 15〜20%）`);
  if (stats.eligible && stats.longest / stats.eligible > 0.4) out.warn('正解の長さ偏り', '集計', `single の正解が唯一最長: ${stats.longest}/${stats.eligible} 問 = ${percent(stats.longest, stats.eligible)}（40% 超）`);
  return stats;
}

// 正規化・空白除去・句読点除去はしない。Unicode の文字単位の 3-gram 集合。
function grams(q) {
  if (!object(q) || !text(q.stem) || !Array.isArray(q.answer) || !Array.isArray(q.choices)) return new Set();
  const correct = [...new Set(q.answer)].filter(a => integerIn(a, 0, q.choices.length - 1)).sort((a, b) => a - b);
  const s = [...(q.stem + correct.map(a => text(q.choices[a]) ? q.choices[a] : '').join(''))];
  const result = new Set();
  for (let i = 0; i + 2 < s.length; i++) result.add(s.slice(i, i + 3).join(''));
  return result;
}

function findSimilar(bank, reports, cross) {
  const records = Object.keys(EXAMS).flatMap(key => (Array.isArray(bank[key]) ? bank[key] : [])
    .map((q, i) => ({ key, id: object(q) && text(q.id) ? q.id : `${i + 1} 問目`, grams: grams(q) })));
  // 転置索引で共通 3-gram 数を蓄積し、集合の総当たりを避ける。
  const postings = new Map();
  const counts = Object.fromEntries(Object.keys(EXAMS).map(key => [key, 0]));
  let across = 0;
  records.forEach((b, j) => {
    const intersections = new Map();
    for (const gram of b.grams) {
      const previous = postings.get(gram) ?? [];
      for (const i of previous) intersections.set(i, (intersections.get(i) ?? 0) + 1);
      previous.push(j);
      postings.set(gram, previous);
    }
    for (const [i, intersection] of intersections) {
      const a = records[i], similarity = intersection / (a.grams.size + b.grams.size - intersection);
      if (similarity < 0.38) continue;
      const target = a.key === b.key ? reports[a.key] : cross;
      target.warn('似ている問題', `${EXAMS[a.key].name}:${a.id} / ${EXAMS[b.key].name}:${b.id}`, `3-gram Jaccard 類似度 ${similarity.toFixed(4)}`);
      if (a.key === b.key) counts[a.key]++; else across++;
    }
  });
  return { counts, across };
}

function printReport(out, all) {
  console.log(`\n${out.name}: エラー ${out.errors.length} 件 / 警告 ${out.warnings.length} 件`);
  for (const [title, list] of [['エラー', out.errors], ['警告', out.warnings]]) {
    const kinds = new Map();
    for (const item of list) {
      if (!kinds.has(item.kind)) kinds.set(item.kind, []);
      kinds.get(item.kind).push(item);
    }
    for (const [kind, items] of kinds) {
      console.log(`  ${title}・${kind}: ${items.length} 件`);
      const shown = title === '警告' && !all ? items.slice(0, 10) : items;
      for (const { id, message } of shown) console.log(`    [${id}] ${message}`);
      if (shown.length < items.length) console.log(`    …残り ${items.length - shown.length} 件（--all で全件表示）`);
    }
  }
}

async function main() {
  const args = process.argv.slice(2), files = args.filter(arg => !arg.startsWith('--'));
  if (args.includes('--help')) {
    console.log('使い方: node tools/validate.mjs [入力ファイル] [--all]\n既定: スクリプトから ../questions.js。指定ファイルの相対パスは実行場所基準。');
    return;
  }
  if (files.length > 1 || args.some(arg => arg.startsWith('--') && arg !== '--all')) throw new Error('引数が不正。--help を参照してください');
  const start = performance.now();
  const path = files.length ? resolve(files[0]) : fileURLToPath(new URL('../questions.js', import.meta.url));
  const context = vm.createContext({ window: {} }, { codeGeneration: { strings: false, wasm: false } });
  new vm.Script(await readFile(path, 'utf8'), { filename: path }).runInContext(context, { timeout: 5000 });
  const bank = context.window.BANK;
  if (!object(bank)) throw new Error('window.BANK がオブジェクトとして定義されていません');
  console.log(`検証ファイル: ${path}\n文字位置・answer は元データの 0 始まり。類似問題は 1 組につき警告 1 件。`);
  const reports = {}, stats = {}, cross = report('試験をまたぐ類似問題');
  for (const key of Object.keys(EXAMS)) {
    reports[key] = report(EXAMS[key].name);
    stats[key] = validateExam(key, bank[key], reports[key]);
  }
  const similar = findSimilar(bank, reports, cross);
  for (const key of Object.keys(EXAMS)) {
    printReport(reports[key], args.includes('--all'));
    const s = stats[key];
    console.log(`  問題数: ${Array.isArray(bank[key]) ? bank[key].length : 0} / single ${s.single} / multi ${s.multi}（${percent(s.multi, Array.isArray(bank[key]) ? bank[key].length : 0)}）`);
    for (const [type, positions] of [['single', s.singlePos], ['multi', s.multiPos]]) {
      const total = positions.reduce((a, b) => a + b, 0);
      console.log(`  正解位置 ${type}（書式不一致の問題も含む有効番号、重複除外、分母は正解要素数）: ${positions.map((n, i) => `${i}:${n} 件 (${percent(n, total)})`).join(' / ')}`);
    }
    console.log(`  single の正解が唯一最長: ${s.longest}/${s.eligible} 問（${percent(s.longest, s.eligible)}、文字数で比較）`);
    console.log(`  試験内の類似問題: ${similar.counts[key]} 組`);
  }
  printReport(cross, args.includes('--all'));
  console.log(`  試験間の類似問題: ${similar.across} 組`);
  const all = [...Object.values(reports), cross];
  const errors = all.reduce((n, r) => n + r.errors.length, 0), warnings = all.reduce((n, r) => n + r.warnings.length, 0);
  console.log(`\n全体: エラー ${errors} 件 / 警告 ${warnings} 件（${((performance.now() - start) / 1000).toFixed(2)} 秒）`);
  process.exitCode = errors ? 1 : 0;
}

main().catch(error => {
  console.error(`\n[入力・実行] ${error.message}\n全体: エラー 1 件 / 警告 0 件`);
  process.exitCode = 1;
});
