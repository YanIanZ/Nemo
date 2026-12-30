//! Standalone, disposable integration against Kelp's actual REEF definitions.
use comfort::prelude::*;
use nemo::registry::Source;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<_> = std::env::args().collect();
    let s = Source {
        root: a[1].clone().into(),
        public_key: a[2].clone(),
        release: a[3].clone(),
    }
    .load()?
    .0;
    let mut engine = ComfortEngine::new(ComfortConfig::default())?;
    let state = engine.state_mut();
    kelp_server::building::register(state)?;
    let item = s.item(100).unwrap();
    let id = ItemId::new(u64::from(item.id.unwrap())).unwrap();
    assert_eq!(item.key, "seaweed");
    assert_eq!(item.behavior.as_deref(), Some("plant"));
    // Explicit operator-approved binding. Nemo does not execute metadata.
    let def = ItemDef {
        id,
        slug: SlugId::parse(&item.key)?,
        display_name: "Seaweed".into(),
        max_stack: item.stack,
        tradeable: item.tradeable,
        placeable_solid: false,
    };
    state.items.register(def.clone())?;
    assert!(state.items.register(def).is_err());
    assert!(state.items.get(ItemId::new(30001).unwrap()).is_some());
    let mut bag = Inventory::new(1)?;
    bag.try_add(&state.items, id, item.stack)?;
    assert!(bag.try_add(&state.items, id, 1).is_err());
    assert_eq!(bag.count_of(id), u32::from(item.stack));
    println!("PASS Kelp REEF + signed Nemo item + Comfort stack and collision enforcement");
    Ok(())
}
