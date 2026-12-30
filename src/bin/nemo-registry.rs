use nemo::registry::*;
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<_> = std::env::args().skip(1).collect();
    let result=match a.as_slice(){
 [op,p] if op=="keygen"=>keygen(p.as_ref())?,
 [op,r,p,i] if op=="publish"=>publish(r.as_ref(),p.as_ref(),i.as_ref())?,
 [op,r,k,i] if op=="rollback"=>rollback(r.as_ref(),k,i)?,
 [op,r,k,i] if op=="verify"=>Source{root:r.into(),public_key:k.clone(),release:i.clone()}.load()?.0.release().to_string(),
 _=>return Err("usage: nemo-registry keygen SECRET | publish ROOT SECRET JSON | verify/rollback ROOT PUBLIC_HEX RELEASE".into())
 };
    println!("{result}");
    Ok(())
}
