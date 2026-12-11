"""OSPMAE's installation features, which mosp keeps
(``mosp.services.features``), and the routes that need each.

Administrators switch features on and off on the Administration page. The
deployment's ``OSPMAE_FEATURE_*`` settings are a ceiling: a feature the
deployment turns off stays off whatever the stored setting says, and its
switch cannot be turned on from the page. A disabled feature answers 404 on
its routes and skips its background tasks, so the installation behaves as
though it does not exist, and the UI hides its pages. Permissions remain
independently authoritative, and existing records are kept while a feature is
off.
"""

from __future__ import annotations

from mosp.services.features import Feature, FeatureCatalogue

# Route modules that belong to one feature as a whole.
OWNERS = {
    "app.api.routes.frameworks": "frameworks",
    "app.api.routes.dependencies": "dependency_scans",
    "app.api.routes.project_questions": "questions",
}
# Each other route that needs a feature, by its path template.
ROUTES = {
    "/v1/manifests": "manifests",
    "/v1/manifests/export": "manifests",
    "/v1/manifests/{manifest_id}": "manifests",
    "/v1/manifests/{manifest_id}/clone": "manifests",
    "/v1/manifests/{manifest_id}/export": "manifests",
    "/v1/manifests/{manifest_id}/sharing": "manifests",
    "/v1/projects/{project_id}/manifest/export": "manifests",
    "/v1/projects/{project_id}/manifest/save": "manifests",
    "/v1/project-versions/{version_id}/capabilities": "frameworks",
    "/v1/project-versions/{version_id}/framework-nodes": "frameworks",
    "/v1/projects/compare": "comparisons",
}


def requirements(route, params=None, query=None) -> frozenset[str]:
    """The features a matched route needs."""
    needed = {OWNERS.get(route.endpoint.__module__), ROUTES.get(route.path)}
    return frozenset(key for key in needed if key)


FEATURES = FeatureCatalogue(
    (
        Feature("frameworks", "Frameworks and capability mapping"),
        Feature("manifests", "Manifests"),
        Feature("comparisons", "Project comparisons"),
        Feature("questions", "Questions and replies"),
        Feature("dependency_scans", "Dependency scans and vulnerabilities"),
        Feature("release_feed", "Release feeds"),
    ),
    routes=requirements,
    deployment_settings=True,
)
