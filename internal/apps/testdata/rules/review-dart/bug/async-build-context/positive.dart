Future<void> open(BuildContext context) async {
  await load();
  Navigator.of(context).pushNamed('/next');
}
