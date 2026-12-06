package store

import (
	"context"
	"net/url"
	"strings"
)

// GlobalSearchResult is a small, tenant-scoped navigation result. Href is
// built from opaque resource identities, never from user-provided text.
type GlobalSearchResult struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Context string `json:"context"`
	Href    string `json:"href"`
}

// GlobalSearch performs bounded, organization-scoped searches. Each resource
// query returns at most five results; pod matching uses the normalized
// inventory's indexed search vector.
func (s *Store) GlobalSearch(ctx context.Context, org, term string) ([]GlobalSearchResult, error) {
	term = strings.TrimSpace(term)
	if len(term) < 2 || len(term) > 80 {
		return []GlobalSearchResult{}, nil
	}
	prefix := strings.ToLower(term) + "%"
	items := make([]GlobalSearchResult, 0, 20)
	rows, err := s.Pool.Query(ctx, `SELECT id::text,name,provider,kubernetes_version FROM clusters
 WHERE organization_id=$1 AND lower(name) LIKE $2 ORDER BY name,id LIMIT 5`, org, prefix)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, name, provider, version string
		if err = rows.Scan(&id, &name, &provider, &version); err != nil {
			rows.Close()
			return nil, err
		}
		context := provider
		if version != "" {
			context += " · Kubernetes " + version
		}
		items = append(items, GlobalSearchResult{Kind: "Cluster", Name: name, Context: context, Href: "/fleet/clusters/" + id})
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	rows, err = s.Pool.Query(ctx, `SELECT n.uid,n.name,c.id::text,c.name,coalesce(n.inventory->>'osImage','') FROM nodes n
 JOIN clusters c ON c.id=n.cluster_id AND c.organization_id=$1
 WHERE n.present AND (lower(n.name) LIKE $2 OR lower(c.name) LIKE $2)
 ORDER BY c.name,n.name,n.uid LIMIT 5`, org, prefix)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var uid, name, clusterID, clusterName, os string
		if err = rows.Scan(&uid, &name, &clusterID, &clusterName, &os); err != nil {
			rows.Close()
			return nil, err
		}
		context := clusterName
		if os != "" {
			context += " · " + os
		}
		items = append(items, GlobalSearchResult{Kind: "Node", Name: name, Context: context, Href: "/fleet/nodes/" + url.PathEscape(uid) + "?clusterId=" + url.QueryEscape(clusterID)})
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	rows, err = s.Pool.Query(ctx, `SELECT p.pod_uid,p.pod_name,p.namespace,c.id::text,c.name,p.node_name
 FROM workload_pod_observations p JOIN clusters c ON c.id=p.cluster_id AND c.organization_id=p.organization_id
 WHERE p.organization_id=$1 AND p.search_vector @@ plainto_tsquery('simple',$2)
 ORDER BY p.pod_name,p.namespace,c.name,p.pod_uid LIMIT 5`, org, term)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var uid, name, namespace, clusterID, clusterName, node string
		if err = rows.Scan(&uid, &name, &namespace, &clusterID, &clusterName, &node); err != nil {
			rows.Close()
			return nil, err
		}
		context := namespace + " · " + clusterName
		if node != "" {
			context += " · " + node
		}
		items = append(items, GlobalSearchResult{Kind: "Pod", Name: name, Context: context, Href: "/workloads/pods/" + url.PathEscape(uid) + "?clusterId=" + url.QueryEscape(clusterID) + "&namespace=" + url.QueryEscape(namespace) + "&name=" + url.QueryEscape(name)})
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	rows, err = s.Pool.Query(ctx, `SELECT id::text,spec->>'name',phase FROM campaigns
 WHERE organization_id=$1 AND lower(spec->>'name') LIKE $2 ORDER BY updated_at DESC,id LIMIT 5`, org, prefix)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, name, phase string
		if err = rows.Scan(&id, &name, &phase); err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, GlobalSearchResult{Kind: "Campaign", Name: name, Context: phase, Href: "/campaigns/" + id})
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	return items, nil
}
