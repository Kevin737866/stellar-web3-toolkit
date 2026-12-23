//! Integration tests for cumulative fee budget enforcement.

use channel_router::pathfinder::Pathfinder;
use channel_router::policy::RoutingPolicy;
use channel_router::{
    find_best_route, Channel, NetworkGraph, Node, NodeFeatures, RouteRequest, RoutingError,
};

fn linear_graph() -> NetworkGraph {
    let mut graph = NetworkGraph::new();
    for id in ["alice", "bob", "carol"] {
        graph.add_node(Node {
            id: id.to_string(),
            public_key: vec![1],
            alias: None,
            online: true,
            last_seen: 0,
            features: NodeFeatures::default(),
        });
    }
    for (id, node_a, node_b) in [("ch1", "alice", "bob"), ("ch2", "bob", "carol")] {
        graph.add_channel(Channel {
            id: id.to_string(),
            node_a: node_a.to_string(),
            node_b: node_b.to_string(),
            capacity_a_to_b: 1_000_000,
            capacity_b_to_a: 1_000_000,
            base_fee: 10,
            fee_rate: 0,
            cltv_delta: 40,
            min_htlc_size: 1,
            max_htlc_size: 1_000_000,
            htlcs_in_flight: 0,
            enabled: true,
            age_seconds: 0,
        });
    }
    graph
}

fn request(max_fee_budget: Option<i128>) -> RouteRequest {
    RouteRequest {
        source: "alice".to_string(),
        destination: "carol".to_string(),
        amount: 1000,
        max_fee_budget,
        max_hops: Some(5),
        find_any: false,
        payment_metadata: None,
        excluded_unavailable: Vec::new(),
    }
}

#[test]
fn test_over_budget_route_is_rejected_by_search_and_policy() {
    let graph = linear_graph();
    let pathfinder = Pathfinder::new();
    let over_budget = request(Some(15));
    let expected = RoutingError::FeeExceedsBudget {
        fee: 20,
        budget: 15,
    };

    // Each of the two hops costs 10 (within budget), but the cumulative fee is 20.
    assert_eq!(
        pathfinder
            .find_route_dijkstra(&graph, &over_budget)
            .unwrap_err(),
        expected
    );
    assert_eq!(
        pathfinder
            .find_route_astar(&graph, &over_budget)
            .unwrap_err(),
        expected
    );
    assert_eq!(
        pathfinder.find_route_bfs(&graph, &over_budget).unwrap_err(),
        expected
    );
    assert_eq!(
        pathfinder
            .find_random_route(&graph, &over_budget)
            .unwrap_err(),
        expected
    );
    assert_eq!(find_best_route(&graph, &over_budget).unwrap_err(), expected);

    // A route found under a sufficient budget must still fail policy evaluation
    // when the request's cumulative fee budget is too low.
    let route = pathfinder
        .find_route_dijkstra(&graph, &request(Some(100)))
        .unwrap();
    assert_eq!(route.total_fees, 20);
    assert_eq!(
        RoutingPolicy::default().route_meets_requirements(&route, &over_budget),
        Err(expected)
    );
}

#[test]
fn test_route_with_fee_equal_to_budget_is_accepted() {
    let graph = linear_graph();
    let pathfinder = Pathfinder::new();
    let exact_budget = request(Some(20));

    let route = pathfinder
        .find_route_dijkstra(&graph, &exact_budget)
        .unwrap();
    assert_eq!(route.total_fees, 20);
    assert_eq!(route.hops.len(), 2);

    assert!(RoutingPolicy::default()
        .route_meets_requirements(&route, &exact_budget)
        .is_ok());
}
