export type ObjectFormatStr = "sha1" | "sha256";
export type VisibilityStr = "public" | "private";
export type ContributionPolicyStr = "anyone" | "collaborators" | "members";

export interface HostedRepoDto {
  did: string;
  owner: string;
  rkey: string;
  name: string;
  object_format: ObjectFormatStr;
  visibility: VisibilityStr;
  contribution_policy: ContributionPolicyStr;
  default_branch: string;
  description: string | null;
  created_at_secs: number;
}

export interface RepoPatchDto {
  name?: string | null;
  rkey?: string | null;
  default_branch?: string | null;
  visibility?: VisibilityStr | null;
  contribution_policy?: ContributionPolicyStr | null;
  description?: string | null;
}
