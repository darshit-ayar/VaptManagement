const Footer = () => {
  return (
    <footer className="w-full py-4 text-center text-sm text-muted-foreground border-t border-border bg-card/50 backdrop-blur-sm">
      © {new Date().getFullYear()} <span className="font-medium text-primary">TrustGrid</span>. All rights reserved.
    </footer>
  );
};

export default Footer;