"""
Azure DevOps Integration Service
Connects to ADO repos, fetches code, PRs, pipelines, and triggers scans.
"""

import os
import base64
import logging
import asyncio
from typing import Optional
from dataclasses import dataclass, field
from datetime import datetime
import aiohttp
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)


@dataclass
class ADOConfig:
    """Azure DevOps configuration."""
    organization: str = ""
    project: str = ""
    pat_token: str = ""
    base_url: str = ""
    
    def __post_init__(self):
        # Load from environment if not provided
        self.organization = self.organization or os.getenv("ADO_ORGANIZATION", "")
        self.project = self.project or os.getenv("ADO_PROJECT", "")
        self.pat_token = self.pat_token or os.getenv("ADO_PAT_TOKEN", "")
        
        if self.organization:
            self.base_url = f"https://dev.azure.com/{self.organization}"
    
    @property
    def is_configured(self) -> bool:
        return bool(self.organization and self.pat_token)
    
    @property
    def auth_header(self) -> dict:
        """Get authorization header for ADO API."""
        if not self.pat_token:
            return {}
        token = base64.b64encode(f":{self.pat_token}".encode()).decode()
        return {"Authorization": f"Basic {token}"}


@dataclass
class RepoInfo:
    """Repository information from ADO."""
    id: str
    name: str
    url: str
    default_branch: str
    project: str
    web_url: str


@dataclass
class PRInfo:
    """Pull Request information from ADO."""
    id: int
    title: str
    description: str
    source_branch: str
    target_branch: str
    status: str
    author: str
    created_date: str
    changed_files: list = field(default_factory=list)


@dataclass
class PipelineInfo:
    """Pipeline information from ADO."""
    id: int
    name: str
    folder: str
    revision: int
    url: str


@dataclass
class FileContent:
    """File content from ADO repo."""
    path: str
    content: str
    size: int
    encoding: str = "utf-8"


class ADOService:
    """
    Azure DevOps integration service.
    """

    async def fetch_all_files(self, branch: str = None, extensions: list[str] = None) -> dict[str, str]:
        """
        Fetch all scannable files from the repository as a dict of path -> content (string).
        Uses fetch_files_for_scan and returns plain string content for agent compatibility.
        """
        # Use config for repo/project
        repo_name = getattr(self.config, 'repo_name', None) or getattr(self.config, 'repo', None) or getattr(self, 'repo_name', None)
        project = getattr(self.config, 'project', None) or getattr(self, 'project', None)
        if not repo_name:
            raise ValueError("ADOService missing repo_name in config for fetch_all_files")
        files = await self.fetch_files_for_scan(repo_name, branch=branch, project=project, extensions=extensions)
        # files is dict[path, FileContent]; convert to dict[path, str]
        return {path: (fc.content if hasattr(fc, 'content') else str(fc)) for path, fc in files.items()}

    def __init__(self, config: Optional[ADOConfig] = None):
        self.config = config or ADOConfig()
        self._session: Optional[aiohttp.ClientSession] = None
    
    async def _get_session(self) -> aiohttp.ClientSession:
        """Get or create aiohttp session."""
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                headers={
                    **self.config.auth_header,
                    "Content-Type": "application/json",
                }
            )
        return self._session
    
    async def close(self):
        """Close the session."""
        if self._session and not self._session.closed:
            await self._session.close()
    
    async def _api_call(self, url: str, method: str = "GET", data: dict = None, expect_json: bool = True) -> dict:
        """Make API call to ADO."""
        logger.debug(f"ADO API call: {method} {url}")
        session = await self._get_session()
        try:
            async with session.request(method, url, json=data) as response:
                logger.debug(f"ADO API response status: {response.status}")
                
                if response.status == 200:
                    content_type = response.headers.get('Content-Type', '')
                    
                    # Handle raw file content (octet-stream)
                    if 'octet-stream' in content_type or 'text/plain' in content_type:
                        text_content = await response.text()
                        return {"content": text_content, "_raw": True}
                    
                    # Try JSON parsing
                    try:
                        return await response.json()
                    except Exception:
                        # Fallback to text if JSON fails
                        text_content = await response.text()
                        return {"content": text_content, "_raw": True}
                        
                elif response.status == 401:
                    logger.error("ADO authentication failed - check PAT token")
                    return {"error": "Authentication failed - check PAT token permissions", "status": 401}
                elif response.status == 404:
                    logger.warning(f"Resource not found: {url}")
                    return {"error": "Not found", "status": 404}
                elif response.status == 203:
                    # Non-authoritative - usually means auth issue
                    logger.error("ADO returned 203 - PAT token may lack required permissions")
                    return {"error": "PAT token lacks required permissions (Code Read)", "status": 203}
                else:
                    text = await response.text()
                    logger.error(f"ADO API error {response.status}: {text}")
                    return {"error": text, "status": response.status}
        except aiohttp.ClientError as e:
            logger.error(f"ADO connection error: {e}")
            return {"error": str(e), "status": 0}
    
    # =========================================================================
    # REPOSITORY OPERATIONS
    # =========================================================================
    
    async def list_repositories(self, project: str = None) -> list[RepoInfo]:
        """List all repositories in a project."""
        project = project or self.config.project
        url = f"{self.config.base_url}/{project}/_apis/git/repositories?api-version=7.0"
        
        result = await self._api_call(url)
        if "error" in result:
            return []
        
        repos = []
        for repo in result.get("value", []):
            repos.append(RepoInfo(
                id=repo["id"],
                name=repo["name"],
                url=repo["url"],
                default_branch=repo.get("defaultBranch", "refs/heads/main"),
                project=repo["project"]["name"],
                web_url=repo["webUrl"],
            ))
        return repos
    
    async def get_repository(self, repo_name: str, project: str = None) -> Optional[RepoInfo]:
        """Get a specific repository by name."""
        project = project or self.config.project
        url = f"{self.config.base_url}/{project}/_apis/git/repositories/{repo_name}?api-version=7.0"
        
        result = await self._api_call(url)
        if "error" in result:
            return None
        
        return RepoInfo(
            id=result["id"],
            name=result["name"],
            url=result["url"],
            default_branch=result.get("defaultBranch", "refs/heads/main"),
            project=result["project"]["name"],
            web_url=result["webUrl"],
        )
    
    async def get_file_content(
        self, 
        repo_name: str, 
        file_path: str, 
        branch: str = None,
        project: str = None
    ) -> Optional[FileContent]:
        """Get content of a specific file from repo."""
        from urllib.parse import quote
        
        project = project or self.config.project
        branch = branch or "main"
        
        # Clean up the file path
        clean_path = file_path.lstrip("/")
        
        # URL-encode project name for spaces and special characters
        encoded_project = quote(project, safe='')
        
        # Use URL path directly (not URL encoded, ADO handles it)
        url = (
            f"{self.config.base_url}/{encoded_project}/_apis/git/repositories/{repo_name}"
            f"/items?path=/{clean_path}&versionDescriptor.version={branch}"
            f"&includeContent=true&api-version=7.0"
        )
        
        logger.debug(f"Fetching file: {url}")
        result = await self._api_call(url)
        
        if "error" in result:
            logger.warning(f"Failed to fetch {file_path}: {result.get('error')}")
            return None
        
        content = result.get("content", "")
        
        # Check if we got raw content directly (octet-stream response)
        if result.get("_raw"):
            content = result.get("content", "")
            if content:
                logger.info(f"Fetched {file_path} (raw): {len(content)} bytes")
                return FileContent(
                    path=file_path,
                    content=content,
                    size=len(content),
                )
        
        # Handle base64 encoded content (ADO may return this for binary or large files)
        if result.get("contentMetadata", {}).get("encoding") == "base64":
            try:
                content = base64.b64decode(content).decode("utf-8")
            except Exception as e:
                logger.warning(f"Failed to decode base64 content for {file_path}: {e}")
                return None
        
        if not content and "objectId" in result:
            # Sometimes content is not inline, need to fetch blob
            blob_url = (
                f"{self.config.base_url}/{encoded_project}/_apis/git/repositories/{repo_name}"
                f"/blobs/{result['objectId']}?api-version=7.0&$format=text"
            )
            session = await self._get_session()
            try:
                async with session.get(blob_url) as response:
                    if response.status == 200:
                        content = await response.text()
            except Exception as e:
                logger.warning(f"Failed to fetch blob for {file_path}: {e}")
        
        if content:
            logger.info(f"Fetched {file_path}: {len(content)} bytes")
            return FileContent(
                path=file_path,
                content=content,
                size=len(content),
            )
        
        return None
    
    async def get_repo_tree(
        self, 
        repo_name: str, 
        path: str = "/",
        branch: str = None,
        project: str = None,
        recursive: bool = True
    ) -> list[str]:
        """Get list of all files in a repo path."""
        from urllib.parse import quote
        
        project = project or self.config.project
        branch = branch or "main"
        
        # URL-encode project name for spaces and special characters
        encoded_project = quote(project, safe='')
        
        url = (
            f"{self.config.base_url}/{encoded_project}/_apis/git/repositories/{repo_name}"
            f"/items?scopePath={path}&recursionLevel={'full' if recursive else 'oneLevel'}"
            f"&versionDescriptor.version={branch}&api-version=7.0"
        )
        
        logger.info(f"Fetching repo tree from: {url}")
        result = await self._api_call(url)
        
        if "error" in result:
            logger.error(f"Failed to get repo tree: {result.get('error')}")
            return []
        
        files = []
        for item in result.get("value", []):
            if not item.get("isFolder", False):
                files.append(item["path"])
        
        logger.info(f"Found {len(files)} files in repo tree")
        return files
    
    # =========================================================================
    # PULL REQUEST OPERATIONS
    # =========================================================================
    
    async def list_pull_requests(
        self, 
        repo_name: str, 
        status: str = "active",
        project: str = None
    ) -> list[PRInfo]:
        """List pull requests for a repository."""
        project = project or self.config.project
        url = (
            f"{self.config.base_url}/{project}/_apis/git/repositories/{repo_name}"
            f"/pullrequests?searchCriteria.status={status}&api-version=7.0"
        )
        
        result = await self._api_call(url)
        if "error" in result:
            return []
        
        prs = []
        for pr in result.get("value", []):
            prs.append(PRInfo(
                id=pr["pullRequestId"],
                title=pr["title"],
                description=pr.get("description", ""),
                source_branch=pr["sourceRefName"].replace("refs/heads/", ""),
                target_branch=pr["targetRefName"].replace("refs/heads/", ""),
                status=pr["status"],
                author=pr["createdBy"]["displayName"],
                created_date=pr["creationDate"],
            ))
        return prs
    
    async def get_pull_request(
        self, 
        repo_name: str, 
        pr_id: int,
        project: str = None
    ) -> Optional[PRInfo]:
        """Get a specific pull request with changed files."""
        project = project or self.config.project
        
        # Get PR details
        url = (
            f"{self.config.base_url}/{project}/_apis/git/repositories/{repo_name}"
            f"/pullrequests/{pr_id}?api-version=7.0"
        )
        result = await self._api_call(url)
        if "error" in result:
            return None
        
        pr_info = PRInfo(
            id=result["pullRequestId"],
            title=result["title"],
            description=result.get("description", ""),
            source_branch=result["sourceRefName"].replace("refs/heads/", ""),
            target_branch=result["targetRefName"].replace("refs/heads/", ""),
            status=result["status"],
            author=result["createdBy"]["displayName"],
            created_date=result["creationDate"],
        )
        
        # Get changed files (iterations)
        iterations_url = (
            f"{self.config.base_url}/{project}/_apis/git/repositories/{repo_name}"
            f"/pullrequests/{pr_id}/iterations?api-version=7.0"
        )
        iterations = await self._api_call(iterations_url)
        
        if "value" in iterations and iterations["value"]:
            last_iteration = iterations["value"][-1]["id"]
            changes_url = (
                f"{self.config.base_url}/{project}/_apis/git/repositories/{repo_name}"
                f"/pullrequests/{pr_id}/iterations/{last_iteration}/changes?api-version=7.0"
            )
            changes = await self._api_call(changes_url)
            
            if "changeEntries" in changes:
                pr_info.changed_files = [
                    entry["item"]["path"] 
                    for entry in changes["changeEntries"]
                    if "item" in entry and "path" in entry["item"]
                ]
        
        return pr_info
    
    async def add_pr_comment(
        self,
        repo_name: str,
        pr_id: int,
        comment: str,
        project: str = None
    ) -> bool:
        """Add a comment to a pull request."""
        project = project or self.config.project
        url = (
            f"{self.config.base_url}/{project}/_apis/git/repositories/{repo_name}"
            f"/pullrequests/{pr_id}/threads?api-version=7.0"
        )
        
        data = {
            "comments": [{"content": comment, "commentType": 1}],
            "status": 1  # Active
        }
        
        result = await self._api_call(url, method="POST", data=data)
        return "error" not in result
    
    # =========================================================================
    # PIPELINE OPERATIONS
    # =========================================================================
    
    async def list_pipelines(self, project: str = None) -> list[PipelineInfo]:
        """List all pipelines in a project."""
        project = project or self.config.project
        url = f"{self.config.base_url}/{project}/_apis/pipelines?api-version=7.0"
        
        result = await self._api_call(url)
        if "error" in result:
            return []
        
        pipelines = []
        for pipeline in result.get("value", []):
            pipelines.append(PipelineInfo(
                id=pipeline["id"],
                name=pipeline["name"],
                folder=pipeline.get("folder", "\\"),
                revision=pipeline.get("revision", 1),
                url=pipeline["url"],
            ))
        return pipelines
    
    async def get_pipeline_yaml(
        self,
        pipeline_id: int,
        project: str = None
    ) -> Optional[str]:
        """Get the YAML content of a pipeline."""
        project = project or self.config.project
        
        # First get pipeline details to find the repo and path
        url = f"{self.config.base_url}/{project}/_apis/pipelines/{pipeline_id}?api-version=7.0"
        result = await self._api_call(url)
        
        if "error" in result:
            return None
        
        # Get the configuration
        config = result.get("configuration", {})
        if config.get("type") == "yaml":
            repo_id = config.get("repository", {}).get("id")
            yaml_path = config.get("path", "azure-pipelines.yml")
            
            if repo_id:
                # Fetch the YAML file content
                file_url = (
                    f"{self.config.base_url}/{project}/_apis/git/repositories/{repo_id}"
                    f"/items?path={yaml_path}&includeContent=true&api-version=7.0"
                )
                file_result = await self._api_call(file_url)
                return file_result.get("content")
        
        return None
    
    # =========================================================================
    # SCAN OPERATIONS (Fetch code for scanning)
    # =========================================================================
    
    async def fetch_files_for_scan(
        self,
        repo_name: str,
        file_paths: list[str] = None,
        branch: str = None,
        project: str = None,
        extensions: list[str] = None
    ) -> dict[str, FileContent]:
        """
        Fetch multiple files from repo for scanning.
        If file_paths is None, fetches all scannable files.
        """
        project = project or self.config.project
        branch = branch or "main"
        extensions = extensions or [".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".cs", ".tf", ".yml", ".yaml", ".json", ".xml", ".bicep", ".sh", ".ps1", ".sql", ".html", ".css", ".vue", ".svelte"]
        
        logger.info(f"fetch_files_for_scan: repo={repo_name}, branch={branch}, project={project}")
        
        # If no specific files, get all files
        if not file_paths:
            logger.info("No specific files - fetching repo tree...")
            all_files = await self.get_repo_tree(repo_name, "/", branch, project)
            logger.info(f"Repo tree returned {len(all_files)} total files")
            
            if not all_files:
                logger.warning("Repo tree is empty - check branch name and permissions")
                return {}
            
            file_paths = [f for f in all_files if any(f.endswith(ext) for ext in extensions)]
            logger.info(f"Filtered to {len(file_paths)} scannable files")
            
            if not file_paths:
                logger.warning(f"No files match extensions: {extensions}")
                # Log sample of what files were found
                logger.info(f"Sample files in repo: {all_files[:10]}")
        
        # Fetch files in parallel
        files = {}
        tasks = [
            self.get_file_content(repo_name, path, branch, project)
            for path in file_paths
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for path, result in zip(file_paths, results):
            if isinstance(result, FileContent):
                files[path] = result
            else:
                logger.warning(f"Failed to fetch {path}: {result}")
        
        return files
    
    async def fetch_pr_files_for_scan(
        self,
        repo_name: str,
        pr_id: int,
        project: str = None
    ) -> tuple[PRInfo, dict[str, FileContent]]:
        """Fetch PR info and all changed files for scanning."""
        project = project or self.config.project
        
        pr_info = await self.get_pull_request(repo_name, pr_id, project)
        if not pr_info:
            return None, {}
        
        # Fetch the changed files from source branch
        files = await self.fetch_files_for_scan(
            repo_name,
            pr_info.changed_files,
            pr_info.source_branch,
            project
        )
        
        return pr_info, files


# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

def parse_ado_url(url: str) -> tuple[str, str, str]:
    """
    Parse an ADO URL to extract organization, project, and repo.
    
    Supports formats:
    - https://dev.azure.com/{org}/{project}/_git/{repo}
    - https://dev.azure.com/{org}/{project}/_git/{repo}?path=...
    - https://{org}.visualstudio.com/{project}/_git/{repo}
    
    Handles URL-encoded characters like %20 for spaces.
    """
    import re
    from urllib.parse import urlparse, unquote
    
    # Remove query parameters first
    parsed = urlparse(url)
    clean_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    
    # Pattern for dev.azure.com
    pattern1 = r"https://dev\.azure\.com/([^/]+)/([^/]+)/_git/([^/?]+)"
    match = re.match(pattern1, clean_url)
    if match:
        org, project, repo = match.groups()
        # URL-decode the values (e.g., %20 -> space)
        return org, unquote(project), unquote(repo)
    
    # Pattern for visualstudio.com
    pattern2 = r"https://([^.]+)\.visualstudio\.com/([^/]+)/_git/([^/?]+)"
    match = re.match(pattern2, clean_url)
    if match:
        org, project, repo = match.groups()
        return org, unquote(project), unquote(repo)
    
    logger.warning(f"Could not parse ADO URL: {url}")
    return None, None, None


async def create_ado_service_from_url(url: str, pat_token: str = None) -> tuple[ADOService, str, str]:
    """
    Create an ADO service from a repo URL.
    Returns (service, project, repo_name).
    """
    org, project, repo = parse_ado_url(url)
    if not org:
        raise ValueError(f"Invalid ADO URL: {url}")
    
    config = ADOConfig(
        organization=org,
        project=project,
        pat_token=pat_token or os.getenv("ADO_PAT_TOKEN", ""),
    )
    
    return ADOService(config), project, repo


# =============================================================================
# TESTING
# =============================================================================

async def test_ado_connection():
    """Test ADO connection with configured credentials."""
    service = ADOService()
    
    if not service.config.is_configured:
        print("ADO not configured. Set ADO_ORGANIZATION and ADO_PAT_TOKEN environment variables.")
        return False
    
    print(f"Testing connection to: {service.config.organization}")
    
    repos = await service.list_repositories()
    if repos:
        print(f"Found {len(repos)} repositories:")
        for repo in repos[:5]:
            print(f"  - {repo.name}")
        return True
    else:
        print("No repositories found or connection failed.")
        return False


if __name__ == "__main__":
    asyncio.run(test_ado_connection())
