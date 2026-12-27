CREATE POLICY p_bad ON public.items FOR SELECT TO authenticated WITH CHECK (true);
