import { RepoBundle } from '../lib/types';
import { GUARDRAIL_REPO } from './repos/guardrailRepo';
import { HONEYPOT_REPO } from './repos/honeypotRepo';
import { THREAT_HUNTER_REPO } from './repos/threatHunterRepo';

export const REPO_BUNDLES: RepoBundle[] = [
  GUARDRAIL_REPO,
  HONEYPOT_REPO,
  THREAT_HUNTER_REPO,
];
