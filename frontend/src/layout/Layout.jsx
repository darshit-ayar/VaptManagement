// src/layout/Layout.jsx
import React from "react";
import { Header } from "../components/Header"; // Ensure using the named export from components/Header
import Footer from "./Footer";
// import "../styles/layout.css"; // Removed legacy styles


const Layout = ({ children }) => {
  return (
    <div className="min-h-screen bg-background relative flex flex-col">
      {/* Background grid effect */}
      <div className="fixed inset-0 bg-[linear-gradient(rgba(56,189,248,0.02)_1px,transparent_1px),linear-gradient(90deg,rgba(56,189,248,0.02)_1px,transparent_1px)] bg-[size:60px_60px] pointer-events-none" />

      <Header />

      <main className="relative container mx-auto px-4 py-6 space-y-8 flex-1">
        {children}
      </main>

      {/* Optional: Footer can be re-enabled if designed to fit the new theme, 
          currently commenting it out or keeping it minimal if it exists. 
          Assuming Footer needs updates or might clash, but let's keep it for structure 
          and let the user decide if it looks bad. The plan said 'Keep Footer'. 
      */}
      <Footer />
    </div>
  );
};

export default Layout;
