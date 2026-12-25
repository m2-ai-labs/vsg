export async function grantPro(id: string) {
  console.log('grant', id);
}

export async function handleStripeEvent(event: any) {
  if (event.type === 'checkout.session.completed') await grantPro(event.data.object.client_reference_id);
}
