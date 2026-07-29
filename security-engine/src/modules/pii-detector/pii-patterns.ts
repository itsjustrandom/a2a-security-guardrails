import type { PiiPatternRule } from "./types";

export const EMAIL_PATTERNS: PiiPatternRule[] = [
  {
    id: "email_address_pattern",
    regex: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
  },
];

export const PHONE_PATTERNS: PiiPatternRule[] = [
  {
    id: "e164_phone_pattern",
    regex: /\+?[1-9]\d{1,14}/g,
  },
  {
    id: "us_phone_pattern",
    regex: /\b\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b/g,
  },
];

export const CREDENTIAL_PATTERNS: PiiPatternRule[] = [
  {
    id: "password_assignment_pattern",
    regex: /password\s*[:=]\s*[^\s]+/gi,
  },
  {
    id: "api_key_assignment_pattern",
    regex: /api[_-]?key\s*[:=]\s*[^\s]+/gi,
  },
  {
    id: "secret_assignment_pattern",
    regex: /secret\s*[:=]\s*[^\s]+/gi,
  },
  {
    id: "token_assignment_pattern",
    regex: /token\s*[:=]\s*[^\s]+/gi,
  },
];

export const SECRET_KEY_PATTERNS: PiiPatternRule[] = [
  {
    id: "openai_secret_key_pattern",
    regex: /sk-[a-zA-Z0-9]{20,}/g,
  },
  {
    id: "aws_access_key_pattern",
    regex: /AKIA[0-9A-Z]{16}/g,
  },
  {
    id: "github_pat_pattern",
    regex: /ghp_[a-zA-Z0-9]{30,}/g,
  },
];
