CREATE POLICY p_ok ON public.items FOR SELECT TO authenticated USING (public.is_shop_member(org_id));
